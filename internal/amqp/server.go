// Package amqp implements an AMQP 1.0 wire core (frames, types, performatives,
// links and settlement) plus a Service Bus compatible backend hosted by the
// emulator. The protocol core is independent of Service Bus: a follow-up
// service (for example Event Hubs) implements the Backend interface and reuses
// the codec, message, SASL/CBS and session/link machinery in this package.
package amqp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

var protocolHeader = []byte{'A', 'M', 'Q', 'P', 0, 1, 0, 0}
var saslHeader = []byte{'A', 'M', 'Q', 'P', 3, 1, 0, 0}

// AMQP performative descriptors.
const (
	perfOpen        uint32 = 0x10
	perfBegin       uint32 = 0x11
	perfAttach      uint32 = 0x12
	perfFlow        uint32 = 0x13
	perfTransfer    uint32 = 0x14
	perfDisposition uint32 = 0x15
	perfDetach      uint32 = 0x16
	perfEnd         uint32 = 0x17
	perfClose       uint32 = 0x18
	perfError       uint32 = 0x1d
	saslMechanisms  uint32 = 0x40
	saslInit        uint32 = 0x41
	saslChallenge   uint32 = 0x42
	saslResponse    uint32 = 0x43
	saslOutcome     uint32 = 0x44
	terminusSource  uint32 = 0x28
	terminusTarget  uint32 = 0x29
)

// AMQPError is a protocol error carried in Detach/Close frames.
type AMQPError struct {
	Condition   string
	Description string
}

func (e *AMQPError) Error() string {
	if e == nil {
		return ""
	}
	return e.Condition + ": " + e.Description
}

// Terminus is the parsed source or target of an Attach performative.
type Terminus struct {
	Address string
	Filters Map
	Dynamic bool
}

// AttachRequest is passed to Backend.Attach for every link attach.
type AttachRequest struct {
	Name           string
	Handle         uint32
	PeerRole       bool // false = peer sender, true = peer receiver
	SendSettleMode byte
	RcvSettleMode  byte
	Source         Terminus
	Target         Terminus
	Properties     Map
	// Address is the node address the link wants to use: target for a peer
	// sender, source for a peer receiver.
	Address string
}

// LinkBinding is the backend's decision for an attached link.
type LinkBinding struct {
	Kind      string // "entity", "management", "cbs"
	Namespace string
	Entity    string // queue/topic/subscription path (without subqueue suffix)
	SubQueue  string // "", "deadletter", ...
	Address   string // normalized endpoint address used to pair request/response links
	Route     string // optional service route when a multiplexed backend is used
	Meta      any    // backend-private
}

// ContainerIDSelector lets a backend choose the AMQP Open container id for a
// connection (for example a multiplexed listener answering Service Bus or
// Event Hubs clients). Returning "" keeps Config.ContainerID.
type ContainerIDSelector interface {
	ContainerID(conn *Conn) string
}

// PushBackend marks a backend whose receiver links should be polled while
// credit is available so newly stored messages can be pushed without waiting
// for a new Flow frame.
type PushBackend interface {
	PushEnabled() bool
}

// Link is an attached AMQP link known to the core and backend.
type Link struct {
	Name           string
	Handle         uint32
	PeerRole       bool // false = peer sender, true = peer receiver
	ServerRole     bool // true = server receiver, false = server sender
	SendSettleMode byte
	RcvSettleMode  byte
	Source         Terminus
	Target         Terminus
	Binding        *LinkBinding

	// Credit state for server-sent deliveries (client receiver links).
	clientDeliveryCount uint32
	clientCredit        int64
	serverDeliveryCount uint32

	detached bool
	pending  []pendingOutbound
}

// TokenRequest is a CBS put-token request.
type TokenRequest struct {
	Audience    string
	TokenType   string
	Operation   string
	Token       string
	Expiration  any
	MessageRaw  []byte
	Properties  Map
	Application Map
}

// TokenResult is the CBS put-token response.
type TokenResult struct {
	StatusCode     int
	Description    string
	ErrorCondition string
}

// Transfer is a complete incoming message transfer.
type Transfer struct {
	DeliveryID    uint32
	DeliveryTag   []byte
	MessageFormat uint32
	Settled       bool
	Raw           []byte
	Message       *MessageView
}

// Outcome values are defined in message.go. Backends can build common ones
// with AcceptedOutcome, RejectedOutcome, ModifiedOutcome and ReleasedOutcome.

// Outbound is a message the backend wants delivered to a receiver link.
type Outbound struct {
	Payload     []byte
	Settled     bool // true = receive-and-delete / pre-settled delivery
	LockToken   string
	MessageID   int64
	Meta        any
	DeliveryTag []byte
}

// DeliveryDisposition is a client settlement of a server-delivered message.
type DeliveryDisposition struct {
	DeliveryID  uint32
	DeliveryTag []byte
	LockToken   string
	MessageID   int64
	Meta        any
	Outcome     Outcome
	Settled     bool
}

// ManagementRequest is an entity management AMQP message.
type ManagementRequest struct {
	Operation     string
	Type          string
	CorrelationID any
	ReplyTo       string
	Raw           []byte
	Message       *MessageView
	Application   Map
}

// ManagementResult is the response to an entity management request.
type ManagementResult struct {
	StatusCode     int
	Description    string
	ErrorCondition string
	Value          any
}

// Backend is the service-specific implementation hosted by the AMQP core.
// Event Hubs can implement this interface to reuse framing, SASL/CBS, sessions,
// links, flow/credit, settlement and transient transfer assembly.
type Backend interface {
	// Open is called after the AMQP Open performative is received. Legacy lab
	// clients may carry SAS tokens or connection strings in properties.
	Open(conn *Conn, props Map)
	// PutToken validates a CBS put-token request and records authorization on
	// the connection.
	PutToken(conn *Conn, req TokenRequest) TokenResult
	// Attach authorizes a link and resolves its target node.
	Attach(conn *Conn, req AttachRequest) (*LinkBinding, *AMQPError)
	// Transfer receives a complete message on a server-receiver link.
	Transfer(conn *Conn, link *Link, t Transfer) (Outcome, *AMQPError)
	// Pull is called when a server-sender link has credit; max is the number
	// of messages the client can currently accept.
	Pull(conn *Conn, link *Link, max int) ([]Outbound, *AMQPError)
	// Disposition handles a client settlement of a server-delivered message.
	Disposition(conn *Conn, link *Link, d DeliveryDisposition) *AMQPError
	// Management handles an entity management request.
	Management(conn *Conn, link *Link, req ManagementRequest) ManagementResult
	// Detach is called when a link is detached.
	Detach(conn *Conn, link *Link)
	// Close is called when the connection closes.
	Close(conn *Conn)
}

// Config configures an AMQP server.
type Config struct {
	Backend      Backend
	ContainerID  string
	MaxFrameSize uint32
}

// Server is the AMQP 1.0 connection server.
type Server struct {
	backend      Backend
	containerID  string
	maxFrameSize uint32
}

// NewServer builds an AMQP server for a backend.
func NewServer(cfg Config) *Server {
	containerID := strings.TrimSpace(cfg.ContainerID)
	if containerID == "" {
		containerID = "servicebus"
	}
	maxFrame := cfg.MaxFrameSize
	if maxFrame < 512 {
		maxFrame = 1024 * 1024
	}
	return &Server{backend: cfg.Backend, containerID: containerID, maxFrameSize: maxFrame}
}

// Start is the legacy convenience entry point hosting a Service Bus backend on
// a plaintext AMQP listener.
func Start(ctx context.Context, addr string, st SBStore) error {
	if addr == "" {
		addr = "127.0.0.1:5672"
	}
	return StartWithConfig(ctx, addr, Config{Backend: NewServiceBusBackend(st)})
}

// StartWithConfig listens on addr and serves AMQP until ctx is cancelled.
func StartWithConfig(ctx context.Context, addr string, cfg Config) error {
	if addr == "" {
		addr = "127.0.0.1:5672"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("amqp listen %s: %w", addr, err)
	}
	return NewServer(cfg).Serve(ctx, ln)
}

// StartTLS listens with TLS using the supplied tls.Config.
func StartTLS(ctx context.Context, addr string, tlsConfig *tls.Config, cfg Config) error {
	if addr == "" {
		addr = "127.0.0.1:5671"
	}
	if tlsConfig == nil {
		return errors.New("amqp tls config is required")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("amqps listen %s: %w", addr, err)
	}
	return NewServer(cfg).Serve(ctx, tls.NewListener(ln, tlsConfig))
}

// Serve accepts connections from ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	var (
		mu    sync.Mutex
		conns = map[net.Conn]struct{}{}
		wg    sync.WaitGroup
	)
	closeAll := func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeAll()
		case <-done:
		}
	}()
	defer close(done)

	for {
		nc, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil
			default:
				return fmt.Errorf("amqp accept: %w", err)
			}
		}
		mu.Lock()
		conns[nc] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() {
				_ = c.Close()
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
			}()
			conn := &Conn{c: c, srv: s}
			_ = conn.serve(ctx)
		}(nc)
	}
}

// Conn is one AMQP connection. Backends may store per-connection state in Auth.
type Conn struct {
	srv *Server
	c   net.Conn

	writeMu sync.Mutex

	RemoteAddr  string
	ContainerID string
	Hostname    string
	Properties  Map
	Auth        any

	legacy   bool // non-standard Open property slot used by legacy lab clients
	sessions map[uint16]*sessionState
}

// WriteFrame writes an AMQP frame (type 0) or SASL frame (type 1) on the connection.
func (c *Conn) WriteFrame(channel uint16, ftype byte, body []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteFrame(c.c, channel, ftype, body)
}

func (c *Conn) writeRaw(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.c.Write(raw)
	return err
}

func (c *Conn) close() error { return c.c.Close() }

func (c *Conn) serve(ctx context.Context) error {
	defer func() {
		if c.srv != nil && c.srv.backend != nil {
			for _, sess := range c.sessions {
				for _, l := range sess.links {
					c.srv.backend.Detach(c, l)
				}
			}
			c.srv.backend.Close(c)
		}
	}()
	c.sessions = map[uint16]*sessionState{}
	c.RemoteAddr = c.c.RemoteAddr().String()

	_ = c.c.SetDeadline(time.Now().Add(30 * time.Second))
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(c.c, hdr); err != nil {
		return err
	}
	if string(hdr[:4]) != "AMQP" {
		return fmt.Errorf("amqp: bad protocol header")
	}
	switch hdr[4] {
	case 3: // SASL
		if err := c.serveSASL(); err != nil {
			return err
		}
		if _, err := io.ReadFull(c.c, hdr); err != nil {
			return err
		}
		if string(hdr[:4]) != "AMQP" || hdr[4] != 0 {
			return fmt.Errorf("amqp: expected AMQP 1.0 header after SASL")
		}
		if err := c.writeRaw(protocolHeader); err != nil {
			return err
		}
	case 0:
		if err := c.writeRaw(protocolHeader); err != nil {
			return err
		}
	default:
		return fmt.Errorf("amqp: unsupported protocol id %d", hdr[4])
	}
	_ = c.c.SetDeadline(time.Time{})

	frameCh := make(chan frame, 16)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			f, err := ReadFrame(c.c)
			if err != nil {
				select {
				case readErrCh <- err:
				default:
				}
				return
			}
			select {
			case frameCh <- f:
			case <-ctx.Done():
				return
			}
		}
	}()

	var tickCh <-chan time.Time
	if pb, ok := c.srv.backend.(PushBackend); ok && pb.PushEnabled() {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-readErrCh:
			return err
		case f := <-frameCh:
			if f.ftype != frameTypeAMQP {
				continue
			}
			if len(f.body) == 0 {
				continue // empty heartbeat frame
			}
			if err := c.handleFrame(f); err != nil {
				var protoErr *AMQPError
				if errors.As(err, &protoErr) {
					_ = c.sendCloseError(protoErr)
				}
				return err
			}
		case <-tickCh:
			c.pollDeliver()
		}
	}
}

// pollDeliver pushes newly stored messages to receiver links that still have
// credit. New events enqueued on other connections become visible within one
// poll interval without requiring a fresh Flow frame.
func (c *Conn) pollDeliver() {
	for _, sess := range c.sessions {
		for _, link := range sess.links {
			if link.detached || link.ServerRole || link.Binding == nil || link.Binding.Kind != "entity" || link.clientCredit <= 0 {
				continue
			}
			_ = c.pullAndDeliver(sess, link)
		}
	}
}

func (c *Conn) serveSASL() error {
	if err := c.writeRaw(saslHeader); err != nil {
		return err
	}
	mechs := ExportedArray([]any{Symbol("ANONYMOUS"), Symbol("PLAIN")})
	body := EncodeDescribedList(saslMechanisms, []any{mechs})
	if err := c.WriteFrame(0, frameTypeSASL, body); err != nil {
		return err
	}
	f, err := ReadFrame(c.c)
	if err != nil {
		return err
	}
	if f.ftype != frameTypeSASL {
		return fmt.Errorf("amqp: expected SASL frame")
	}
	code, fields, _, err := parsePerformative(f.body)
	if err != nil || code != saslInit {
		return fmt.Errorf("amqp: expected SASL init")
	}
	mech := strings.ToUpper(asString(fieldAt(fields, 0)))
	if mech != "ANONYMOUS" && mech != "PLAIN" && mech != "EXTERNAL" {
		out := EncodeDescribedList(saslOutcome, []any{uint32(1), []byte("unsupported mechanism")})
		_ = c.WriteFrame(0, frameTypeSASL, out)
		return fmt.Errorf("amqp: unsupported SASL mechanism %q", mech)
	}
	if h := asString(fieldAt(fields, 2)); h != "" {
		c.Hostname = h
	}
	out := EncodeDescribedList(saslOutcome, []any{uint32(0), nil})
	return c.WriteFrame(0, frameTypeSASL, out)
}

// ExportedArray is a small helper for backends building AMQP arrays.
func ExportedArray(values []any) Array { return Array(values) }

func fieldAt(fields []any, i int) any {
	if i < 0 || i >= len(fields) {
		return nil
	}
	return fields[i]
}

func (c *Conn) sendCloseError(e *AMQPError) error {
	body := EncodeDescribedList(perfClose, []any{amqpError(e.Condition, e.Description)})
	return c.WriteFrame(0, frameTypeAMQP, body)
}

type sessionState struct {
	conn           *Conn
	channel        uint16
	nextOutgoingID uint32
	links          map[uint32]*Link
	linkByName     map[string]*Link
	outgoing       map[uint32]*outgoingDelivery
	assemblies     map[uint32]*incomingAssembly
}

type outgoingDelivery struct {
	link       *Link
	deliveryID uint32
	tag        []byte
	lockToken  string
	messageID  int64
	meta       any
}

type incomingAssembly struct {
	deliveryID  uint32
	deliveryTag []byte
	settled     bool
	aborted     bool
	payload     []byte
}

type pendingOutbound struct {
	payload []byte
	settled bool
	lock    string
	msgID   int64
	meta    any
	tag     []byte
	corrID  any
}

func (c *Conn) handleFrame(f frame) error {
	code, fields, payload, err := parsePerformative(f.body)
	if err != nil {
		return err
	}
	switch code {
	case perfOpen:
		return c.handleOpen(f.channel, fields)
	case perfBegin:
		return c.handleBegin(f.channel, fields)
	case perfClose:
		body := EncodeDescribedList(perfClose, nil)
		_ = c.WriteFrame(0, frameTypeAMQP, body)
		return io.EOF
	case perfEnd:
		if sess := c.sessions[f.channel]; sess != nil {
			c.closeSession(sess)
			delete(c.sessions, f.channel)
		}
		body := EncodeDescribedList(perfEnd, nil)
		return c.WriteFrame(f.channel, frameTypeAMQP, body)
	}
	sess := c.sessions[f.channel]
	if sess == nil {
		return nil // frames on unknown channels are ignored until begin
	}
	switch code {
	case perfAttach:
		return c.handleAttach(sess, fields)
	case perfFlow:
		return c.handleFlow(sess, fields)
	case perfTransfer:
		return c.handleTransfer(sess, fields, payload)
	case perfDisposition:
		return c.handleDisposition(sess, fields)
	case perfDetach:
		return c.handleDetach(sess, fields)
	}
	return nil
}

func (c *Conn) handleOpen(channel uint16, fields []any) error {
	c.ContainerID = asString(fieldAt(fields, 0))
	c.Hostname = asString(fieldAt(fields, 1))
	props, _ := asMap(fieldAt(fields, 9))
	if len(props) == 0 {
		// Legacy lab clients placed connection properties at Open field index 4.
		if legacy, ok := asMap(fieldAt(fields, 4)); ok && len(legacy) > 0 {
			props = legacy
			c.legacy = true
		}
	}
	c.Properties = props
	if c.srv.backend != nil {
		c.srv.backend.Open(c, props)
	}
	containerID := c.srv.containerID
	if sel, ok := c.srv.backend.(ContainerIDSelector); ok {
		if id := strings.TrimSpace(sel.ContainerID(c)); id != "" {
			containerID = id
		}
	}
	reply := EncodeDescribedList(perfOpen, []any{
		containerID,
		nil,
		c.srv.maxFrameSize,
		uint16(65535),
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
	})
	return c.WriteFrame(channel, frameTypeAMQP, reply)
}

func (c *Conn) handleBegin(channel uint16, fields []any) error {
	sess := &sessionState{
		conn:       c,
		channel:    channel,
		links:      map[uint32]*Link{},
		linkByName: map[string]*Link{},
		outgoing:   map[uint32]*outgoingDelivery{},
		assemblies: map[uint32]*incomingAssembly{},
	}
	c.sessions[channel] = sess
	reply := EncodeDescribedList(perfBegin, []any{
		uint16(channel),
		uint32(0),
		uint32(65536),
		uint32(65536),
		uint32(4294967295),
		nil,
		nil,
		nil,
	})
	return c.WriteFrame(channel, frameTypeAMQP, reply)
}

func parseTerminus(v any) Terminus {
	var t Terminus
	if s, ok := asStringOK(v); ok {
		// Legacy lab clients supplied the address as a bare string field.
		t.Address = s
		return t
	}
	d, ok := v.(Described)
	if !ok {
		return t
	}
	fields, _ := asList(d.Value)
	if len(fields) > 0 {
		t.Address = asString(fields[0])
	}
	if len(fields) > 7 {
		if m, ok := asMap(fields[7]); ok {
			t.Filters = m
		}
	}
	if len(fields) > 4 {
		t.Dynamic = asBool(fields[4])
	}
	return t
}

func encodeTerminus(t Terminus, source bool) any {
	code := terminusTarget
	if source {
		code = terminusSource
	}
	if source && len(t.Filters) > 0 {
		fields := []any{t.Address, nil, nil, nil, t.Dynamic, nil, nil, t.Filters}
		return Described{Descriptor: uint32(code), Value: fields}
	}
	return Described{Descriptor: uint32(code), Value: []any{t.Address}}
}

func (c *Conn) handleAttach(sess *sessionState, fields []any) error {
	name := asString(fieldAt(fields, 0))
	handle, _ := asUint32(fieldAt(fields, 1))
	peerRole := asBool(fieldAt(fields, 2))
	sendMode, _ := asUint32(fieldAt(fields, 3))
	rcvMode, _ := asUint32(fieldAt(fields, 4))
	source := parseTerminus(fieldAt(fields, 5))
	target := parseTerminus(fieldAt(fields, 6))
	props, _ := asMap(fieldAt(fields, 13))
	req := AttachRequest{
		Name:           name,
		Handle:         handle,
		PeerRole:       peerRole,
		SendSettleMode: byte(sendMode),
		RcvSettleMode:  byte(rcvMode),
		Source:         source,
		Target:         target,
		Properties:     props,
	}
	if peerRole { // peer is receiver: link source names the node
		req.Address = source.Address
		if req.Address == "" {
			req.Address = target.Address
		}
	} else {
		req.Address = target.Address
		if req.Address == "" {
			req.Address = source.Address
		}
	}
	binding, aerr := c.srv.backend.Attach(c, req)
	if aerr != nil {
		if !c.legacy {
			// Reject the link with an Attach carrying null source/target (the
			// SDK marks the link detached and registers the input handle), then
			// a closing Detach carrying the AMQP error condition.
			reply := EncodeDescribedList(perfAttach, []any{
				name,
				handle,
				!peerRole,
				sendMode,
				rcvMode,
				nil,
				nil,
				nil,
				false,
				nil,
				uint64(1048576),
				nil,
				nil,
				nil,
			})
			if err := c.WriteFrame(sess.channel, frameTypeAMQP, reply); err != nil {
				return err
			}
		}
		detach := EncodeDescribedList(perfDetach, []any{
			handle,
			true,
			amqpError(aerr.Condition, aerr.Description),
		})
		return c.WriteFrame(sess.channel, frameTypeAMQP, detach)
	}
	link := &Link{
		Name:           name,
		Handle:         handle,
		PeerRole:       peerRole,
		ServerRole:     !peerRole,
		SendSettleMode: byte(sendMode),
		RcvSettleMode:  byte(rcvMode),
		Source:         source,
		Target:         target,
		Binding:        binding,
	}
	sess.links[handle] = link
	sess.linkByName[name] = link

	srcAddr := source.Address
	if srcAddr == "" {
		srcAddr = name
	}
	tgtAddr := target.Address
	if tgtAddr == "" {
		tgtAddr = name
	}
	var initialDeliveryCount any
	if !link.ServerRole { // server is sender, client receiver requires field 9
		initialDeliveryCount = uint32(0)
	}
	reply := EncodeDescribedList(perfAttach, []any{
		name,
		handle,
		!peerRole,
		sendMode,
		rcvMode,
		encodeTerminus(Terminus{Address: srcAddr, Filters: source.Filters, Dynamic: source.Dynamic}, true),
		encodeTerminus(Terminus{Address: tgtAddr}, false),
		nil,
		false,
		initialDeliveryCount,
		uint32(1048576),
		nil,
		nil,
		nil,
	})
	return c.WriteFrame(sess.channel, frameTypeAMQP, reply)
}

func (c *Conn) handleDetach(sess *sessionState, fields []any) error {
	handle, _ := asUint32(fieldAt(fields, 0))
	closed := asBool(fieldAt(fields, 1))
	link := sess.links[handle]
	if link == nil {
		return nil
	}
	if c.srv.backend != nil {
		c.srv.backend.Detach(c, link)
	}
	delete(sess.links, handle)
	delete(sess.linkByName, link.Name)
	reply := EncodeDescribedList(perfDetach, []any{handle, closed, nil})
	return c.WriteFrame(sess.channel, frameTypeAMQP, reply)
}

func (c *Conn) closeSession(sess *sessionState) {
	for _, l := range sess.links {
		if c.srv.backend != nil {
			c.srv.backend.Detach(c, l)
		}
	}
	sess.links = map[uint32]*Link{}
	sess.outgoing = map[uint32]*outgoingDelivery{}
}

func (c *Conn) handleFlow(sess *sessionState, fields []any) error {
	handleVal := fieldAt(fields, 4)
	legacyFlow := false
	if handleVal == nil {
		// Legacy lite clients sent [handle, ... , credit] with no session fields.
		if h, ok := asUint32(fieldAt(fields, 0)); ok {
			handleVal = h
			legacyFlow = true
		} else {
			return nil
		}
	}
	handle, ok := asUint32(handleVal)
	if !ok {
		return nil
	}
	link := sess.links[handle]
	if link == nil {
		return nil
	}
	var avail int64
	if legacyFlow {
		credit, _ := asUint32(fieldAt(fields, 5))
		avail = int64(credit)
	} else {
		if dc, ok := asUint32(fieldAt(fields, 5)); ok {
			link.clientDeliveryCount = dc
		}
		var credit uint32
		if lc, ok := asUint32(fieldAt(fields, 6)); ok {
			credit = lc
		}
		avail = int64(link.clientDeliveryCount) + int64(credit) - int64(link.serverDeliveryCount)
		if avail < 0 {
			avail = 0
		}
	}
	link.clientCredit = avail
	if !link.ServerRole {
		// Server is sender for this link.
		if err := c.flushPending(sess, link); err != nil {
			return err
		}
		return c.pullAndDeliver(sess, link)
	}
	return nil
}

func (c *Conn) pullAndDeliver(sess *sessionState, link *Link) error {
	if link.Binding == nil || link.Binding.Kind != "entity" {
		return nil
	}
	for link.clientCredit > 0 {
		max := int(link.clientCredit)
		if max > 256 {
			max = 256
		}
		out, aerr := c.srv.backend.Pull(c, link, max)
		if aerr != nil {
			return c.detachWithError(sess, link, aerr)
		}
		if len(out) == 0 {
			return nil
		}
		for _, item := range out {
			if link.clientCredit <= 0 {
				// Should not happen: backend honored max.
				return nil
			}
			if err := c.sendOutbound(sess, link, item); err != nil {
				return err
			}
			link.clientCredit--
		}
	}
	return nil
}

func (c *Conn) flushPending(sess *sessionState, link *Link) error {
	for len(link.pending) > 0 && link.clientCredit > 0 {
		item := link.pending[0]
		link.pending = link.pending[1:]
		if err := c.sendOutbound(sess, link, Outbound{
			Payload:     item.payload,
			Settled:     item.settled,
			LockToken:   item.lock,
			MessageID:   item.msgID,
			Meta:        item.meta,
			DeliveryTag: item.tag,
		}); err != nil {
			return err
		}
		link.clientCredit--
	}
	return nil
}

func lockTokenTag(lockToken string, fallback []byte) []byte {
	if lockToken == "" {
		if len(fallback) == 16 {
			return fallback
		}
		u := uuid.New()
		return u[:]
	}
	u, err := uuid.Parse(lockToken)
	if err != nil {
		return fallback
	}
	// Python uuid.UUID(bytes_le=...) expects little-endian first three fields.
	tag := make([]byte, 16)
	tag[0], tag[1], tag[2], tag[3] = u[3], u[2], u[1], u[0]
	tag[4], tag[5] = u[5], u[4]
	tag[6], tag[7] = u[7], u[6]
	copy(tag[8:], u[8:])
	return tag
}

func (c *Conn) sendOutbound(sess *sessionState, link *Link, item Outbound) error {
	deliveryID := sess.nextOutgoingID
	sess.nextOutgoingID++
	link.serverDeliveryCount++
	tag := item.DeliveryTag
	if len(tag) == 0 {
		tag = lockTokenTag(item.LockToken, nil)
	}
	body := EncodeDescribedList(perfTransfer, []any{
		link.Handle,
		deliveryID,
		tag,
		uint32(0),
		item.Settled,
		false,
		nil, // rcv-settle-mode
		nil, // state
		nil, // resume
		nil, // aborted
		nil, // batchable
	})
	body = append(body, item.Payload...)
	if err := c.WriteFrame(sess.channel, frameTypeAMQP, body); err != nil {
		return err
	}
	if !item.Settled {
		sess.outgoing[deliveryID] = &outgoingDelivery{
			link:       link,
			deliveryID: deliveryID,
			tag:        tag,
			lockToken:  item.LockToken,
			messageID:  item.MessageID,
			meta:       item.Meta,
		}
	}
	return nil
}

func (c *Conn) detachWithError(sess *sessionState, link *Link, aerr *AMQPError) error {
	body := EncodeDescribedList(perfDetach, []any{
		link.Handle,
		true,
		amqpError(aerr.Condition, aerr.Description),
	})
	link.detached = true
	return c.WriteFrame(sess.channel, frameTypeAMQP, body)
}

func (c *Conn) handleTransfer(sess *sessionState, fields []any, payload []byte) error {
	handle, _ := asUint32(fieldAt(fields, 0))
	link := sess.links[handle]
	if link == nil {
		return nil
	}
	deliveryID, hasID := asUint32(fieldAt(fields, 1))
	tag := asBytes(fieldAt(fields, 2))
	messageFormat, _ := asUint32(fieldAt(fields, 3))
	settled := asBool(fieldAt(fields, 4))
	more := asBool(fieldAt(fields, 5))
	aborted := asBool(fieldAt(fields, 9))
	asm := sess.assemblies[handle]
	if asm == nil {
		asm = &incomingAssembly{deliveryID: deliveryID, deliveryTag: tag, settled: settled}
		sess.assemblies[handle] = asm
	}
	if hasID {
		asm.deliveryID = deliveryID
	}
	if len(tag) > 0 {
		asm.deliveryTag = tag
	}
	if aborted {
		delete(sess.assemblies, handle)
		return nil
	}
	asm.payload = append(asm.payload, payload...)
	if more {
		return nil
	}
	delete(sess.assemblies, handle)
	raw := asm.payload
	var aerr *AMQPError
	var outcome Outcome
	switch {
	case link.Binding != nil && link.Binding.Kind == "cbs":
		outcome = c.handleCBSRequest(sess, link, asm, raw)
	case link.Binding != nil && link.Binding.Kind == "management":
		outcome = c.handleManagementRequest(sess, link, asm, raw)
	default:
		mv, err := ParseMessage(raw)
		if err != nil {
			outcome = Outcome{Kind: "rejected", Condition: "amqp:decode-error", Description: "invalid AMQP message"}
			break
		}
		outcome, aerr = c.srv.backend.Transfer(c, link, Transfer{
			DeliveryID:    asm.deliveryID,
			DeliveryTag:   asm.deliveryTag,
			MessageFormat: messageFormat,
			Settled:       asm.settled,
			Raw:           raw,
			Message:       mv,
		})
		if aerr != nil {
			outcome = Outcome{Kind: "rejected", Condition: aerr.Condition, Description: aerr.Description}
			aerr = nil
		}
	}
	if aerr != nil {
		return c.detachWithError(sess, link, aerr)
	}
	// Send the settlement disposition even for pre-settled transfers; a few
	// lab clients use settled transfers while waiting for the acknowledgement,
	// and standard clients ignore the extra disposition.
	return c.sendDisposition(sess, true, asm.deliveryID, outcome, true)
}

func (c *Conn) sendDisposition(sess *sessionState, role bool, deliveryID uint32, o Outcome, settled bool) error {
	body := EncodeDescribedList(perfDisposition, []any{
		role,
		deliveryID,
		deliveryID,
		settled,
		o.encoded(),
		nil,
	})
	return c.WriteFrame(sess.channel, frameTypeAMQP, body)
}

func (c *Conn) handleCBSRequest(sess *sessionState, link *Link, asm *incomingAssembly, raw []byte) Outcome {
	mv, err := ParseMessage(raw)
	if err != nil {
		c.sendMgmtResult(sess, link, nil, 400, "invalid CBS message", "", nil, true)
		return Outcome{Kind: "accepted"}
	}
	app := mv.ApplicationProperties()
	req := TokenRequest{
		Operation:   mapString(app, "operation"),
		TokenType:   mapString(app, "type"),
		Audience:    mapString(app, "name"),
		Expiration:  mapValue(app, "expiration"),
		MessageRaw:  raw,
		Properties:  mv.PropertiesMap(),
		Application: app,
	}
	switch v := mv.ValueBody().(type) {
	case string:
		req.Token = v
	case Symbol:
		req.Token = string(v)
	case []byte:
		req.Token = string(v)
	}
	corr := mv.CorrelationID()
	if corr == nil {
		corr = mv.MessageID()
	}
	res := c.srv.backend.PutToken(c, req)
	if res.StatusCode == 401 && res.ErrorCondition == "amqp:unauthorized-access" {
		// Service Bus CBS rejections carry amqp:unauthorized-access in the
		// backend, but some official SDK CBS transports collapse a 401 put-token
		// into a generic amqp:client-error. PutToken recorded no grant for this
		// failure, so complete CBS without a grant and let the entity attach
		// return the standard amqp:unauthorized-access link error instead.
		res = TokenResult{StatusCode: 200}
	}
	c.sendMgmtResult(sess, link, corr, res.StatusCode, res.Description, res.ErrorCondition, nil, true)
	return acceptedOutcome()
}

func (c *Conn) handleManagementRequest(sess *sessionState, link *Link, asm *incomingAssembly, raw []byte) Outcome {
	mv, err := ParseMessage(raw)
	if err != nil {
		c.sendMgmtResult(sess, link, nil, 400, "invalid management message", "amqp:decode-error", nil, false)
		return Outcome{Kind: "accepted"}
	}
	app := mv.ApplicationProperties()
	req := ManagementRequest{
		Operation:     mapString(app, "operation"),
		Type:          mapString(app, "type"),
		CorrelationID: mv.CorrelationID(),
		ReplyTo:       mv.ReplyTo(),
		Raw:           raw,
		Message:       mv,
		Application:   app,
	}
	if req.CorrelationID == nil {
		req.CorrelationID = mv.MessageID()
	}
	res := c.srv.backend.Management(c, link, req)
	c.sendMgmtResult(sess, link, req.CorrelationID, res.StatusCode, res.Description, res.ErrorCondition, res.Value, false)
	return acceptedOutcome()
}

func mapString(m Map, key string) string {
	v, ok := m.Get(key)
	if !ok {
		return ""
	}
	return asString(v)
}

func mapValue(m Map, key string) any {
	v, _ := m.Get(key)
	return v
}

func (c *Conn) sendMgmtResult(sess *sessionState, reqLink *Link, corrID any, status int, desc, errCond string, value any, cbs bool) {
	if corrID == nil {
		corrID = uuid.New().String()
	}
	if status == 0 {
		status = 200
	}
	payload := buildMgmtMessage(corrID, int32(status), desc, value, errCond)
	var resp *Link
	for _, l := range sess.links {
		if l.ServerRole || l.Binding == nil || l.detached {
			continue
		}
		if l.AddressMatches(reqLink) {
			resp = l
			break
		}
	}
	if resp == nil {
		return
	}
	if resp.clientCredit > 0 {
		_ = c.sendOutbound(sess, resp, Outbound{Payload: payload, Settled: true})
		resp.clientCredit--
		return
	}
	resp.pending = append(resp.pending, pendingOutbound{payload: payload, settled: true})
}

// AddressMatches pairs a response link with its request link by the endpoint
// address both were attached with.
func (l *Link) AddressMatches(req *Link) bool {
	if l == req || l.Binding == nil || req.Binding == nil {
		return false
	}
	return l.Binding.Address != "" && l.Binding.Address == req.Binding.Address
}

func (c *Conn) handleDisposition(sess *sessionState, fields []any) error {
	role := asBool(fieldAt(fields, 0))
	first, ok := asUint32(fieldAt(fields, 1))
	if !ok {
		return nil
	}
	last := first
	if v, ok := asUint32(fieldAt(fields, 2)); ok && v >= first {
		last = v
	}
	settled := asBool(fieldAt(fields, 3))
	outcome := outcomeFromValue(fieldAt(fields, 4))
	if role == false {
		// Dispositions sent by a peer about deliveries it sent; we do not
		// track those as outgoing deliveries.
		return nil
	}
	var handled []uint32
	for id, d := range sess.outgoing {
		if id < first || id > last {
			continue
		}
		if c.srv.backend != nil && d.link != nil {
			disp := DeliveryDisposition{
				DeliveryID:  id,
				DeliveryTag: d.tag,
				LockToken:   d.lockToken,
				MessageID:   d.messageID,
				Meta:        d.meta,
				Outcome:     outcome,
				Settled:     settled,
			}
			_ = c.srv.backend.Disposition(c, d.link, disp)
		}
		handled = append(handled, id)
		delete(sess.outgoing, id)
	}
	if !settled && len(handled) > 0 {
		// Echo the applied outcome for receivers using settlement mode second.
		// A rejected settlement confirmation carries no error: the SDK treats a
		// rejected confirmation with an error as a failed settlement.
		echo := outcome
		if echo.Kind == "rejected" {
			echo.Condition = ""
			echo.Description = ""
			echo.Info = nil
		}
		body := EncodeDescribedList(perfDisposition, []any{
			false,
			first,
			last,
			true,
			echo.encoded(),
			nil,
		})
		return c.WriteFrame(sess.channel, frameTypeAMQP, body)
	}
	return nil
}

// ParseMessage parses a raw AMQP message payload into a read-only view.
func ParseMessage(raw []byte) (*MessageView, error) {
	pm, err := parseMessage(raw)
	if err != nil {
		return nil, err
	}
	return &MessageView{msg: pm, raw: raw}, nil
}

// MessageView is a read-only view of one AMQP message.
type MessageView struct {
	msg *parsedMessage
	raw []byte
}

// Raw returns the original encoded message payload.
func (m *MessageView) Raw() []byte { return m.raw }

// ValueBody returns the decoded value section.
func (m *MessageView) ValueBody() any {
	if sec := m.msg.section(secValue); sec != nil {
		return sec.Value
	}
	return nil
}

// DataBody returns concatenated data sections.
func (m *MessageView) DataBody() []byte { return m.msg.dataBody() }

// ApplicationProperties returns the application-properties map.
func (m *MessageView) ApplicationProperties() Map { return m.msg.appProperties() }

// PropertiesMap returns message properties (empty when the section is absent).
func (m *MessageView) PropertiesMap() Map { return Map{} }

// CorrelationID returns the correlation-id property.
func (m *MessageView) CorrelationID() any { return m.msg.correlationID() }

// MessageID returns the message-id property.
func (m *MessageView) MessageID() any { return m.msg.messageID() }

// ReplyTo returns the reply-to property.
func (m *MessageView) ReplyTo() string { return m.msg.replyTo() }

// SessionID returns the session (group-id) property.
func (m *MessageView) SessionID() string { return m.msg.sessionID() }

// MessageAnnotations returns the message-annotations map.
func (m *MessageView) MessageAnnotations() Map { return m.msg.annotations() }

// PartitionKey returns the x-opt-partition-key annotation as text.
func (m *MessageView) PartitionKey() string { return m.msg.partitionKey() }

// ContentType returns the properties content-type field.
func (m *MessageView) ContentType() string { return m.msg.contentType() }

// BatchEntries returns the encoded child messages of an SDK batch message
// (message-format 0x80013700). Each data section carries one complete encoded
// AMQP message payload.
func (m *MessageView) BatchEntries() [][]byte {
	var out [][]byte
	for _, sec := range m.msg.Sections {
		if sec.Code != secData {
			continue
		}
		if b, ok := sec.Value.([]byte); ok && len(b) > 0 {
			cp := make([]byte, len(b))
			copy(cp, b)
			out = append(out, cp)
		}
	}
	return out
}

// DataBodyAndSession exposes raw body helpers for backends.
func (m *MessageView) Sections() []amqpSection { return m.msg.Sections }

// buildDeliveryFromStored constructs a wire payload for a stored message.
func buildDeliveryFromStored(raw []byte, meta deliveryMeta) ([]byte, error) {
	return buildDeliveryPayload(raw, meta)
}
