package amqp

import (
	"os"
	"strings"
	"sync"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

const (
	muxRouteServiceBus = "servicebus"
	muxRouteEventHubs  = "eventhubs"
)

type muxConnState struct {
	sb      any
	eh      any
	service string
}

// MultiplexBackend serves Service Bus and Event Hubs on one AMQP/AMQPS
// listener, dispatching CBS tokens, links and management calls by address or
// authenticated service.
type MultiplexBackend struct {
	SB *ServiceBusBackend
	EH *EventHubsBackend

	mu    sync.Mutex
	conns map[*Conn]*muxConnState
}

// NewMultiplexBackend builds a multiplexing backend for Service Bus and Event Hubs.
func NewMultiplexBackend(sb *ServiceBusBackend, eh *EventHubsBackend) *MultiplexBackend {
	return &MultiplexBackend{SB: sb, EH: eh, conns: map[*Conn]*muxConnState{}}
}

func (m *MultiplexBackend) state(conn *Conn) *muxConnState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conns == nil {
		m.conns = map[*Conn]*muxConnState{}
	}
	st := m.conns[conn]
	if st == nil {
		st = &muxConnState{}
		m.conns[conn] = st
	}
	return st
}

func (m *MultiplexBackend) lookupState(conn *Conn) *muxConnState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns[conn]
}

func (m *MultiplexBackend) swap(conn *Conn, svc string) (*muxConnState, any) {
	st := m.state(conn)
	saved := conn.Auth
	if svc == muxRouteEventHubs {
		conn.Auth = st.eh
	} else {
		conn.Auth = st.sb
	}
	return st, saved
}

func (m *MultiplexBackend) restore(conn *Conn, svc string, st *muxConnState, saved any) {
	if svc == muxRouteEventHubs {
		st.eh = conn.Auth
	} else {
		st.sb = conn.Auth
	}
	conn.Auth = saved
}

// PushEnabled enables server push polling for receiver links (Event Hubs).
func (m *MultiplexBackend) PushEnabled() bool { return true }

// ContainerID picks a realistic container id for the client family. An
// explicit NOCTAXRIS_AZ_AMQP_CONTAINER_ID overrides both services.
func (m *MultiplexBackend) ContainerID(conn *Conn) string {
	if v := strings.TrimSpace(os.Getenv("NOCTAXRIS_AZ_AMQP_CONTAINER_ID")); v != "" {
		return v
	}
	if conn != nil {
		switch cid := strings.ToLower(conn.ContainerID); {
		case strings.Contains(cid, "eventhub"):
			return "eventhubs"
		case strings.Contains(cid, "servicebus"):
			return "servicebus"
		}
		for _, entry := range conn.Properties {
			val := strings.ToLower(asString(entry.Value))
			switch {
			case strings.Contains(val, "eventhub"):
				return "eventhubs"
			case strings.Contains(val, "servicebus"):
				return "servicebus"
			}
		}
	}
	return "eventhubs"
}

// Open initializes both per-service connection auth states.
func (m *MultiplexBackend) Open(conn *Conn, props Map) {
	st, saved := m.swap(conn, muxRouteServiceBus)
	m.SB.Open(conn, props)
	m.restore(conn, muxRouteServiceBus, st, saved)

	st, saved = m.swap(conn, muxRouteEventHubs)
	m.EH.Open(conn, props)
	m.restore(conn, muxRouteEventHubs, st, saved)
}

func (m *MultiplexBackend) hasAuth(st *muxConnState, svc string) bool {
	if st == nil {
		return false
	}
	if svc == muxRouteEventHubs {
		if e, ok := st.eh.(*ehConnState); ok && e != nil && (len(e.entries) > 0 || len(e.legacyTokens) > 0) {
			return true
		}
		return false
	}
	if s, ok := st.sb.(*sbConnState); ok && s != nil && (len(s.entries) > 0 || len(s.legacyTokens) > 0) {
		return true
	}
	return false
}

func (m *MultiplexBackend) tryPutToken(conn *Conn, svc string, req TokenRequest) TokenResult {
	st, saved := m.swap(conn, svc)
	var res TokenResult
	if svc == muxRouteEventHubs {
		res = m.EH.PutToken(conn, req)
	} else {
		res = m.SB.PutToken(conn, req)
	}
	m.restore(conn, svc, st, saved)
	if res.StatusCode == 200 {
		st.service = svc
	}
	return res
}

// PutToken routes CBS put-token between Service Bus and Event Hubs.
func (m *MultiplexBackend) PutToken(conn *Conn, req TokenRequest) TokenResult {
	st := m.state(conn)
	rawToken := strings.TrimSpace(req.Token)
	tokenType := strings.ToLower(strings.TrimSpace(req.TokenType))
	isSAS := strings.HasPrefix(strings.ToLower(rawToken), "sharedaccesssignature ")
	if !isSAS {
		isJWT := strings.Contains(tokenType, "jwt") || strings.Count(rawToken, ".") == 2 || tokenType == ""
		if isJWT {
			return m.tryPutToken(conn, muxRouteEventHubs, req)
		}
	}

	first, second := muxRouteServiceBus, muxRouteEventHubs
	if isSAS {
		ehFirst := false
		if parsed, ok := authn.ParseServiceBusSAS(rawToken); ok {
			_, path := parseURIHostPath(parsed.ResourceURI)
			segs := splitPathSegments(path)
			if len(segs) >= 3 {
				for _, seg := range segs[1:] {
					if strings.EqualFold(seg, "consumergroups") || strings.EqualFold(seg, "partitions") {
						ehFirst = true
						break
					}
				}
			}
			if !ehFirst && len(segs) > 0 {
				hub := segs[0]
				hubExists := m.EH.HubExistsAnywhere(hub)
				queueExists := m.SB.EntityExistsAnywhere(hub)
				switch {
				case hubExists && !queueExists:
					ehFirst = true
				case hubExists && queueExists && (st.service == muxRouteEventHubs || (m.hasAuth(st, muxRouteEventHubs) && !m.hasAuth(st, muxRouteServiceBus))):
					ehFirst = true
				}
			}
		}
		if ehFirst {
			first, second = muxRouteEventHubs, muxRouteServiceBus
		}
	}
	firstRes := m.tryPutToken(conn, first, req)
	if firstRes.StatusCode == 200 {
		return firstRes
	}
	if second == "" || second == first {
		return firstRes
	}
	secondRes := m.tryPutToken(conn, second, req)
	if secondRes.StatusCode == 200 {
		return secondRes
	}
	return firstRes
}

func muxAddressIs(raw, node string) bool {
	lower := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
	return lower == node || strings.HasSuffix(lower, "/"+node)
}

func (m *MultiplexBackend) routeEntityAddress(conn *Conn, address string) string {
	if looksLikeEventHubsAddress(address) {
		return muxRouteEventHubs
	}
	st := m.lookupState(conn)
	hub := ehAddressBaseHub(address)
	hub = strings.TrimSpace(hub)
	if hub == "" {
		if st != nil && st.service != "" {
			return st.service
		}
		return muxRouteServiceBus
	}
	hubExists := m.EH.HubExistsAnywhere(hub)
	queueExists := m.SB.EntityExistsAnywhere(hub)
	switch {
	case hubExists && !queueExists:
		return muxRouteEventHubs
	case queueExists && !hubExists:
		return muxRouteServiceBus
	case hubExists && queueExists:
		if st != nil && st.service == muxRouteEventHubs {
			return muxRouteEventHubs
		}
		if st != nil && m.hasAuth(st, muxRouteEventHubs) && !m.hasAuth(st, muxRouteServiceBus) {
			return muxRouteEventHubs
		}
		return muxRouteServiceBus
	default:
		if st != nil && st.service != "" {
			return st.service
		}
		return muxRouteServiceBus
	}
}

// Attach dispatches a link to the Event Hubs or Service Bus backend.
func (m *MultiplexBackend) Attach(conn *Conn, req AttachRequest) (*LinkBinding, *AMQPError) {
	address := req.Address
	if strings.TrimSpace(address) == "" {
		if req.PeerRole {
			address = req.Source.Address
			if address == "" {
				address = req.Target.Address
			}
		} else {
			address = req.Target.Address
			if address == "" {
				address = req.Source.Address
			}
		}
	}
	if muxAddressIs(address, "$cbs") {
		return &LinkBinding{Kind: "cbs", Address: "$cbs", Route: "mux"}, nil
	}
	st := m.state(conn)
	svc := ""
	if muxAddressIs(address, "$management") {
		svc = st.service
		if svc == "" {
			switch {
			case m.hasAuth(st, muxRouteEventHubs) && !m.hasAuth(st, muxRouteServiceBus):
				svc = muxRouteEventHubs
			case m.hasAuth(st, muxRouteServiceBus):
				svc = muxRouteServiceBus
			default:
				svc = muxRouteServiceBus
			}
		}
	} else {
		svc = m.routeEntityAddress(conn, address)
	}
	var binding *LinkBinding
	var aerr *AMQPError
	authState, saved := m.swap(conn, svc)
	if svc == muxRouteEventHubs {
		binding, aerr = m.EH.Attach(conn, req)
	} else {
		binding, aerr = m.SB.Attach(conn, req)
	}
	m.restore(conn, svc, authState, saved)
	if aerr != nil {
		return nil, aerr
	}
	if binding != nil {
		binding.Route = svc
	}
	return binding, nil
}

func (m *MultiplexBackend) linkRoute(conn *Conn, link *Link) string {
	if link != nil && link.Binding != nil && link.Binding.Route != "" && link.Binding.Route != "mux" {
		return link.Binding.Route
	}
	if st := m.lookupState(conn); st != nil && st.service != "" {
		return st.service
	}
	return muxRouteServiceBus
}

// Transfer dispatches an inbound transfer to the link's service backend.
func (m *MultiplexBackend) Transfer(conn *Conn, link *Link, t Transfer) (Outcome, *AMQPError) {
	svc := m.linkRoute(conn, link)
	st, saved := m.swap(conn, svc)
	var out Outcome
	var aerr *AMQPError
	if svc == muxRouteEventHubs {
		out, aerr = m.EH.Transfer(conn, link, t)
	} else {
		out, aerr = m.SB.Transfer(conn, link, t)
	}
	m.restore(conn, svc, st, saved)
	return out, aerr
}

// Pull dispatches receiver credit pulls to the link's service backend.
func (m *MultiplexBackend) Pull(conn *Conn, link *Link, max int) ([]Outbound, *AMQPError) {
	svc := m.linkRoute(conn, link)
	st, saved := m.swap(conn, svc)
	var out []Outbound
	var aerr *AMQPError
	if svc == muxRouteEventHubs {
		out, aerr = m.EH.Pull(conn, link, max)
	} else {
		out, aerr = m.SB.Pull(conn, link, max)
	}
	m.restore(conn, svc, st, saved)
	return out, aerr
}

// Disposition dispatches client settlement to the link's service backend.
func (m *MultiplexBackend) Disposition(conn *Conn, link *Link, d DeliveryDisposition) *AMQPError {
	svc := m.linkRoute(conn, link)
	st, saved := m.swap(conn, svc)
	var aerr *AMQPError
	if svc == muxRouteEventHubs {
		aerr = m.EH.Disposition(conn, link, d)
	} else {
		aerr = m.SB.Disposition(conn, link, d)
	}
	m.restore(conn, svc, st, saved)
	return aerr
}

// Management dispatches entity management requests to the link's service backend.
func (m *MultiplexBackend) Management(conn *Conn, link *Link, req ManagementRequest) ManagementResult {
	svc := m.linkRoute(conn, link)
	if link == nil || link.Binding == nil || link.Binding.Route == "" || link.Binding.Route == "mux" {
		// $management links are attached after CBS; route by operation
		// shape when no service marker is available.
		st := m.lookupState(conn)
		if st != nil && st.service != "" {
			svc = st.service
		}
	}
	st, saved := m.swap(conn, svc)
	var res ManagementResult
	if svc == muxRouteEventHubs {
		res = m.EH.Management(conn, link, req)
	} else {
		res = m.SB.Management(conn, link, req)
	}
	m.restore(conn, svc, st, saved)
	return res
}

// Detach notifies the link's service backend.
func (m *MultiplexBackend) Detach(conn *Conn, link *Link) {
	if link == nil || link.Binding == nil || link.Binding.Route == "mux" {
		return
	}
	svc := m.linkRoute(conn, link)
	st, saved := m.swap(conn, svc)
	if svc == muxRouteEventHubs {
		m.EH.Detach(conn, link)
	} else {
		m.SB.Detach(conn, link)
	}
	m.restore(conn, svc, st, saved)
}

// Close releases per-connection state in both service backends.
func (m *MultiplexBackend) Close(conn *Conn) {
	st := m.lookupState(conn)
	if st != nil {
		saved := conn.Auth
		conn.Auth = st.sb
		m.SB.Close(conn)
		st.sb = conn.Auth
		conn.Auth = st.eh
		m.EH.Close(conn)
		st.eh = conn.Auth
		conn.Auth = saved
	}
	m.mu.Lock()
	delete(m.conns, conn)
	m.mu.Unlock()
}
