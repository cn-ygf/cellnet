package quic

import (
	"context"
	"crypto/tls"
	"github.com/davyxu/cellnet"
	"github.com/davyxu/cellnet/peer"
	quicgo "github.com/quic-go/quic-go"
	"net"
	"sync"
	"time"
)

type quicConnector struct {
	peer.SessionManager

	peer.CorePeerProperty
	peer.CoreContextSet
	peer.CoreRunningTag
	peer.CoreProcBundle
	peer.CoreCaptureIOPanic

	defaultSes *quicSession

	// QUIC连接
	conn      *quicgo.Conn
	connGuard sync.RWMutex

	tryConnTimes int // 尝试连接次数

	sesEndSignal sync.WaitGroup

	reconDur time.Duration

	insecureSkipVerify bool
}

func (self *quicConnector) Start() cellnet.Peer {

	self.WaitStopFinished()

	if self.IsRunning() {
		return self
	}

	go self.connect(self.Address())

	return self
}

func (self *quicConnector) Session() cellnet.Session {
	return self.defaultSes
}

func (self *quicConnector) SetSessionManager(raw interface{}) {
	self.SessionManager = raw.(peer.SessionManager)
}

func (self *quicConnector) SetInsecureSkipVerify(v bool) {
	self.insecureSkipVerify = v
}

func (self *quicConnector) Stop() {
	if !self.IsRunning() {
		return
	}

	if self.IsStopping() {
		return
	}

	self.StartStopping()

	// 通知发送关闭
	self.defaultSes.Close()

	// 关闭QUIC连接
	self.connGuard.RLock()
	conn := self.conn
	self.connGuard.RUnlock()
	if conn != nil {
		conn.CloseWithError(0, "connector stopped")
	}

	// 等待线程结束
	self.WaitStopFinished()
}

func (self *quicConnector) ReconnectDuration() time.Duration {
	return self.reconDur
}

func (self *quicConnector) SetReconnectDuration(v time.Duration) {
	self.reconDur = v
}

func (self *quicConnector) Port() int {

	self.connGuard.RLock()
	conn := self.conn
	self.connGuard.RUnlock()

	if conn == nil {
		return 0
	}

	return conn.LocalAddr().(*net.UDPAddr).Port
}

const reportConnectFailedLimitTimes = 3

// 连接器，传入连接地址
func (self *quicConnector) connect(address string) {

	self.SetRunning(true)

	tlsConfig := &tls.Config{
		NextProtos:         []string{"cellnet-quic"},
		InsecureSkipVerify: self.insecureSkipVerify,
	}

	for {
		self.tryConnTimes++

		// 尝试QUIC连接
		conn, err := quicgo.DialAddr(context.Background(), address, tlsConfig, nil)

		if err != nil {

			if self.tryConnTimes <= reportConnectFailedLimitTimes {
				log.Errorf("#quic.connect failed(%s) %v", self.Name(), err.Error())

				if self.tryConnTimes == reportConnectFailedLimitTimes {
					log.Errorf("(%s) continue reconnecting, but mute log", self.Name())
				}
			}

			// 没重连就退出
			if self.ReconnectDuration() == 0 || self.IsStopping() {

				self.ProcEvent(&cellnet.RecvMsgEvent{
					Ses: self.defaultSes,
					Msg: &cellnet.SessionConnectError{},
				})
				break
			}

			// 有重连就等待
			time.Sleep(self.ReconnectDuration())

			// 继续连接
			continue
		}

		// 保存连接
		self.connGuard.Lock()
		self.conn = conn
		self.connGuard.Unlock()

		// 打开一个stream
		stream, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			log.Errorf("#quic.openstream failed(%s) %v", self.Name(), err.Error())
			conn.CloseWithError(0, "open stream failed")

			if self.ReconnectDuration() == 0 || self.IsStopping() {
				self.ProcEvent(&cellnet.RecvMsgEvent{
					Ses: self.defaultSes,
					Msg: &cellnet.SessionConnectError{},
				})
				break
			}

			time.Sleep(self.ReconnectDuration())
			continue
		}

		self.sesEndSignal.Add(1)

		self.defaultSes.setStream(stream)

		self.defaultSes.Start()

		self.tryConnTimes = 0

		self.ProcEvent(&cellnet.RecvMsgEvent{Ses: self.defaultSes, Msg: &cellnet.SessionConnected{}})

		self.sesEndSignal.Wait()

		self.defaultSes.setStream(nil)

		// 关闭QUIC连接
		self.connGuard.Lock()
		if self.conn != nil {
			self.conn.CloseWithError(0, "session ended")
			self.conn = nil
		}
		self.connGuard.Unlock()

		// 没重连就退出/主动退出
		if self.IsStopping() || self.ReconnectDuration() == 0 {
			break
		}

		// 有重连就等待
		time.Sleep(self.ReconnectDuration())

		// 继续连接
		continue

	}

	self.SetRunning(false)

	self.EndStopping()
}

func (self *quicConnector) IsReady() bool {

	return self.SessionCount() != 0
}

func (self *quicConnector) TypeName() string {
	return "quic.Connector"
}

func init() {

	peer.RegisterPeerCreator(func() cellnet.Peer {
		self := &quicConnector{
			SessionManager: new(peer.CoreSessionManager),
		}

		self.defaultSes = newSession(nil, self, func() {
			self.sesEndSignal.Done()
		})

		return self
	})
}
