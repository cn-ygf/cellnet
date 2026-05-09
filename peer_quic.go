package cellnet

import "time"

// QUIC接受器，具备会话访问
type QUICAcceptor interface {
	GenericPeer

	// 访问会话
	SessionAccessor

	// 设置TLS证书文件
	SetTLS(certFile, keyFile string)

	// 查看当前侦听端口
	Port() int
}

// QUIC连接器
type QUICConnector interface {
	GenericPeer

	// 设置重连时间
	SetReconnectDuration(time.Duration)

	// 获取重连时间
	ReconnectDuration() time.Duration

	// 默认会话
	Session() Session

	// 设置会话管理器 实现peer.SessionManager接口
	SetSessionManager(raw interface{})

	// 查看当前连接使用的端口
	Port() int

	// 是否跳过TLS证书验证（用于自签证书测试）
	SetInsecureSkipVerify(v bool)
}
