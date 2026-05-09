package quic

import (
	"context"
	"crypto/tls"
	"github.com/davyxu/cellnet"
	"github.com/davyxu/cellnet/peer"
	"github.com/davyxu/cellnet/util"
	quicgo "github.com/quic-go/quic-go"
	"net"
	"strings"
)

// QUIC接受器
type quicAcceptor struct {
	peer.SessionManager
	peer.CorePeerProperty
	peer.CoreContextSet
	peer.CoreRunningTag
	peer.CoreProcBundle
	peer.CoreCaptureIOPanic

	// QUIC listener
	listener *quicgo.Listener

	// TLS证书
	certFile string
	keyFile  string
}

func (self *quicAcceptor) SetTLS(certFile, keyFile string) {
	self.certFile = certFile
	self.keyFile = keyFile
}

func (self *quicAcceptor) Port() int {
	if self.listener == nil {
		return 0
	}

	return self.listener.Addr().(*net.UDPAddr).Port
}

func (self *quicAcceptor) IsReady() bool {
	return self.IsRunning()
}

// 异步开始侦听
func (self *quicAcceptor) Start() cellnet.Peer {

	self.WaitStopFinished()

	if self.IsRunning() {
		return self
	}

	// 加载TLS证书
	if self.certFile == "" || self.keyFile == "" {
		log.Errorf("#quic.listen failed(%s) TLS cert and key are required for QUIC", self.Name())
		return self
	}

	cert, err := tls.LoadX509KeyPair(self.certFile, self.keyFile)
	if err != nil {
		log.Errorf("#quic.listen failed(%s) load TLS: %v", self.Name(), err)
		self.SetRunning(false)
		return self
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"cellnet-quic"},
	}

	ln, err := util.DetectPort(self.Address(), func(a *util.Address, port int) (interface{}, error) {
		return quicgo.ListenAddr(a.HostPortString(port), tlsConfig, nil)
	})

	if err != nil {
		log.Errorf("#quic.listen failed(%s) %v", self.Name(), err.Error())
		self.SetRunning(false)
		return self
	}

	self.listener = ln.(*quicgo.Listener)

	log.Infof("#quic.listen(%s) %s", self.Name(), self.ListenAddress())

	go self.accept()

	return self
}

func (self *quicAcceptor) ListenAddress() string {
	pos := strings.Index(self.Address(), ":")
	if pos == -1 {
		return self.Address()
	}

	host := self.Address()[:pos]

	return util.JoinAddress(host, self.Port())
}

func (self *quicAcceptor) accept() {
	self.SetRunning(true)

	for {
		// 接受QUIC连接
		conn, err := self.listener.Accept(context.Background())

		if self.IsStopping() {
			break
		}

		if err != nil {
			log.Errorf("#quic.accept failed(%s) %v", self.Name(), err.Error())
			break
		}

		// 每个QUIC连接可以有多个stream，启动独立goroutine处理
		go self.handleConnection(conn)
	}

	self.SetRunning(false)

	self.EndStopping()
}

func (self *quicAcceptor) handleConnection(conn *quicgo.Conn) {
	for {
		// 接受新的stream
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			// 连接关闭
			return
		}

		// 每个stream作为一个Session
		go self.onNewSession(stream)
	}
}

func (self *quicAcceptor) onNewSession(stream *quicgo.Stream) {

	ses := newSession(stream, self, nil)

	ses.Start()

	self.ProcEvent(&cellnet.RecvMsgEvent{
		Ses: ses,
		Msg: &cellnet.SessionAccepted{},
	})
}

// 停止侦听器
func (self *quicAcceptor) Stop() {
	if !self.IsRunning() {
		return
	}

	if self.IsStopping() {
		return
	}

	self.StartStopping()

	self.listener.Close()

	// 断开所有连接
	self.CloseAllSession()

	// 等待线程结束
	self.WaitStopFinished()
}

func (self *quicAcceptor) TypeName() string {
	return "quic.Acceptor"
}

func init() {

	peer.RegisterPeerCreator(func() cellnet.Peer {
		p := &quicAcceptor{
			SessionManager: new(peer.CoreSessionManager),
		}

		return p
	})
}
