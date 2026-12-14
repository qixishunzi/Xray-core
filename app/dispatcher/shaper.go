package dispatcher

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

// Shaper is attached to one dispatched connection by an application that
// embeds Xray (see SetAdmitter). It is how such an application enforces
// per-user / per-inbound speed limits, connection limits and kill switches
// without forking the protocol implementations.
//
// Uplink is called before n bytes travel from the client towards the target,
// Downlink before n bytes travel back to the client. Both may block (rate
// limiting) and return an error to abort the connection. Close is called
// exactly once when the connection ends.
type Shaper interface {
	Uplink(n int32) error
	Downlink(n int32) error
	Close()
}

// RouteObserver may be implemented by a Shaper to receive a race-free snapshot
// of the connection's resolved/sniffed destination, content protocol, selected
// outbound tag, and matched routing rule tag right before outbound dispatch.
type RouteObserver interface {
	OnRoute(target net.Destination, protocol, outboundTag, ruleTag string)
}

func notifyRoute(ctx context.Context, s Shaper, ruleTag string) {
	ro, ok := s.(RouteObserver)
	if !ok || ro == nil {
		return
	}
	var target net.Destination
	var outTag string
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
		ob := obs[len(obs)-1]
		outTag = ob.Tag
		target = ob.Target
		if ob.RouteTarget.IsValid() && ob.RouteTarget.Address.Family().IsDomain() {
			target = ob.RouteTarget
		} else if !target.IsValid() {
			target = ob.OriginalTarget
		}
	}
	proto := ""
	if c := session.ContentFromContext(ctx); c != nil {
		proto = c.Protocol
	}
	ro.OnRoute(target, proto, outTag, ruleTag)
}

// Admitter is consulted for every dispatched connection that originates from
// an inbound. It returns the Shaper for the connection (nil: no shaping) or an
// error that rejects the connection. It runs on the dispatch path, so it must
// be fast and must not block.
//
// Spliced traffic (XTLS Vision on Linux) is copied by the kernel and bypasses
// the Shaper. An admitter that rate-limits a connection should therefore set
// inbound.CanSpliceCopy = 3; splice state only ever moves from 2 to 1, so this
// reliably keeps the connection on the shaped path.
type Admitter func(ctx context.Context, inbound *session.Inbound) (Shaper, error)

var admitter atomic.Pointer[Admitter]

// SetAdmitter installs the process-wide admitter; nil removes it. The
// standalone xray binary never installs one, so this changes nothing unless
// an embedding application opts in.
func SetAdmitter(a Admitter) {
	if a == nil {
		admitter.Store(nil)
		return
	}
	admitter.Store(&a)
}

// admit runs the installed admitter for a connection coming from an inbound.
func admit(ctx context.Context) (Shaper, error) {
	p := admitter.Load()
	if p == nil {
		return nil, nil
	}
	in := session.InboundFromContext(ctx)
	if in == nil {
		return nil, nil
	}
	s, err := (*p)(ctx, in)
	if err != nil {
		return nil, errors.New("connection rejected by admission policy").Base(err)
	}
	return s, nil
}

// shapedConn releases its Shaper once, whichever happens first: the
// connection context ends, or the downlink writer is closed or interrupted.
type shapedConn struct {
	Shaper
	once sync.Once
}

func newShapedConn(ctx context.Context, s Shaper) *shapedConn {
	c := &shapedConn{Shaper: s}
	// TimeoutOnly flows (such as XUDP) outlive their initial Mux/XHTTP carrier
	// context and terminate when their pipes/links close on inactivity or end.
	if !session.TimeoutOnlyFromContext(ctx) {
		context.AfterFunc(ctx, c.release)
	}
	return c
}

func (c *shapedConn) release() { c.once.Do(c.Shaper.Close) }

// shapedWriter calls fn before forwarding each MultiBuffer.
type shapedWriter struct {
	buf.Writer
	fn      func(int32) error
	conn    *shapedConn
	release bool // closing / interrupting this writer ends the connection
}

func (w *shapedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if n := mb.Len(); n > 0 {
		if err := w.fn(n); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *shapedWriter) Close() error {
	err := common.Close(w.Writer)
	if w.release {
		w.conn.release()
	}
	return err
}

func (w *shapedWriter) Interrupt() {
	common.Interrupt(w.Writer)
	if w.release {
		w.conn.release()
	}
}

// shapedReader calls fn after each read, before handing the data on. It keeps
// the reader interfaces the dispatch path relies on (timeouts, interrupt).
type shapedReader struct {
	reader  buf.Reader
	fn      func(int32) error
	conn    *shapedConn
	release bool
}

func (r *shapedReader) check(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := mb.Len(); n > 0 {
		if ferr := r.fn(n); ferr != nil {
			buf.ReleaseMulti(mb)
			return nil, ferr
		}
	}
	return mb, err
}

func (r *shapedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.check(r.reader.ReadMultiBuffer())
}

func (r *shapedReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	if tr, ok := r.reader.(buf.TimeoutReader); ok {
		return r.check(tr.ReadMultiBufferTimeout(d))
	}
	return r.check(r.reader.ReadMultiBuffer())
}

func (r *shapedReader) Interrupt() {
	common.Interrupt(r.reader)
	if r.release && r.conn != nil {
		r.conn.release()
	}
}

func (r *shapedReader) Close() error {
	err := common.Close(r.reader)
	if r.release && r.conn != nil {
		r.conn.release()
	}
	return err
}

// shape wraps w in sw. A user stats writer stays outermost: the splice path
// (proxy.CopyRawConnIfExist) finds it by type to credit kernel-copied bytes
// to the user, and would silently skip user stats behind a wrapper.
func shape(w buf.Writer, sw *shapedWriter) buf.Writer {
	if st, ok := w.(*SizeStatWriter); ok {
		sw.Writer = st.Writer
		st.Writer = sw
		return st
	}
	sw.Writer = w
	return sw
}

// shapePipes attaches s to the two pipe halves created by Dispatch: the
// inbound writes client data into inboundLink.Writer (uplink) and the outbound
// writes response data into outboundLink.Writer (downlink).
func shapePipes(ctx context.Context, s Shaper, inboundLink, outboundLink *transport.Link) {
	c := newShapedConn(ctx, s)
	inboundLink.Writer = shape(inboundLink.Writer, &shapedWriter{fn: s.Uplink, conn: c})
	outboundLink.Writer = shape(outboundLink.Writer, &shapedWriter{fn: s.Downlink, conn: c, release: true})
}

// shapeLink attaches s to a link handed to DispatchLink: its reader carries
// client data (uplink) and its writer goes back to the client (downlink).
func shapeLink(ctx context.Context, s Shaper, link *transport.Link) {
	c := newShapedConn(ctx, s)
	link.Reader = &shapedReader{reader: link.Reader, fn: s.Uplink, conn: c, release: true}
	link.Writer = shape(link.Writer, &shapedWriter{fn: s.Downlink, conn: c, release: true})
}
