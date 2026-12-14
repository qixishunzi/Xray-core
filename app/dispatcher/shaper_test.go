package dispatcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type testShaper struct {
	up, down atomic.Int64
	closed   atomic.Int32
	limit    int64 // abort uplink once more than limit bytes were seen (0 = never)
}

var errQuota = errors.New("quota exhausted")

func (s *testShaper) Uplink(n int32) error {
	if v := s.up.Add(int64(n)); s.limit > 0 && v > s.limit {
		return errQuota
	}
	return nil
}
func (s *testShaper) Downlink(n int32) error { s.down.Add(int64(n)); return nil }
func (s *testShaper) Close()                 { s.closed.Add(1) }

func mb(n int) buf.MultiBuffer {
	b := buf.New()
	b.Extend(int32(n))
	return buf.MultiBuffer{b}
}

func TestAdmitterIsOptIn(t *testing.T) {
	SetAdmitter(nil)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})
	if s, err := admit(ctx); s != nil || err != nil {
		t.Fatal("no admitter installed: nothing must change")
	}

	var seen *session.Inbound
	SetAdmitter(func(ctx context.Context, in *session.Inbound) (Shaper, error) {
		seen = in
		if in.User != nil && in.User.Email == "blocked" {
			return nil, errQuota
		}
		return nil, nil
	})
	defer SetAdmitter(nil)

	if s, err := admit(context.Background()); s != nil || err != nil {
		t.Fatal("connections without an inbound are not admitted through the hook")
	}
	in := &session.Inbound{User: &protocol.MemoryUser{Email: "blocked"}, Source: net.TCPDestination(net.LocalHostIP, 1)}
	if _, err := admit(session.ContextWithInbound(context.Background(), in)); !errors.Is(err, errQuota) {
		t.Fatalf("rejection must carry the admitter's reason, got %v", err)
	}
	if seen != in {
		t.Fatal("admitter must receive the session inbound")
	}
}

func TestShapePipesCountsBothDirectionsAndReleasesOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &testShaper{}
	ur, uw := pipe.New()
	dr, dw := pipe.New()
	in := &transport.Link{Reader: dr, Writer: uw}
	out := &transport.Link{Reader: ur, Writer: dw}
	shapePipes(ctx, s, in, out)

	if err := in.Writer.WriteMultiBuffer(mb(100)); err != nil {
		t.Fatal(err)
	}
	if err := out.Writer.WriteMultiBuffer(mb(250)); err != nil {
		t.Fatal(err)
	}
	if s.up.Load() != 100 || s.down.Load() != 250 {
		t.Fatalf("up=%d down=%d", s.up.Load(), s.down.Load())
	}
	// the outbound closing the downlink ends the connection
	common.Close(out.Writer)
	cancel()
	time.Sleep(20 * time.Millisecond)
	if s.closed.Load() != 1 {
		t.Fatalf("Close must run exactly once, ran %d times", s.closed.Load())
	}
	buf.ReleaseMulti(must(ur.ReadMultiBuffer()))
}

func TestShaperErrorAbortsTransfer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &testShaper{limit: 150}
	ur, uw := pipe.New()
	_, dw := pipe.New()
	in := &transport.Link{Writer: uw}
	shapePipes(ctx, s, in, &transport.Link{Reader: ur, Writer: dw})
	if err := in.Writer.WriteMultiBuffer(mb(100)); err != nil {
		t.Fatal(err)
	}
	if err := in.Writer.WriteMultiBuffer(mb(100)); !errors.Is(err, errQuota) {
		t.Fatalf("expected the shaper error, got %v", err)
	}
}

func TestShapeLinkKeepsReaderInterfaces(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &testShaper{}
	r, w := pipe.New()
	_, dw := pipe.New()
	link := &transport.Link{Reader: r, Writer: dw}
	shapeLink(ctx, s, link)

	if _, ok := link.Reader.(buf.TimeoutReader); !ok {
		t.Fatal("DispatchLink sniffing needs a buf.TimeoutReader")
	}
	if _, ok := link.Reader.(common.Interruptible); !ok {
		t.Fatal("reader must stay interruptible")
	}
	common.Must(w.WriteMultiBuffer(mb(64)))
	got, err := link.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(time.Second)
	if err != nil || got.Len() != 64 || s.up.Load() != 64 {
		t.Fatalf("read %d err=%v uplink=%d", got.Len(), err, s.up.Load())
	}
	buf.ReleaseMulti(got)
	common.Must(link.Writer.WriteMultiBuffer(mb(10)))
	if s.down.Load() != 10 {
		t.Fatal("downlink not shaped")
	}
}

func must(m buf.MultiBuffer, err error) buf.MultiBuffer {
	common.Must(err)
	return m
}

// The user stats writer must stay the outermost writer: the splice path finds
// it by type to credit kernel-copied bytes to the user.
func TestShapingKeepsUserStatsWriterOutermost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &testShaper{}
	ur, uw := pipe.New()
	dr, dw := pipe.New()
	upStat, downStat := new(statsCounter), new(statsCounter)
	in := &transport.Link{Reader: dr, Writer: &SizeStatWriter{Counter: upStat, Writer: uw}}
	out := &transport.Link{Reader: ur, Writer: &SizeStatWriter{Counter: downStat, Writer: dw}}
	shapePipes(ctx, s, in, out)

	sw, ok := out.Writer.(*SizeStatWriter)
	if !ok || sw.Counter != downStat {
		t.Fatalf("downlink writer is %T, want the user stats writer", out.Writer)
	}
	if _, ok := in.Writer.(*SizeStatWriter); !ok {
		t.Fatalf("uplink writer is %T, want the user stats writer", in.Writer)
	}
	if err := in.Writer.WriteMultiBuffer(mb(100)); err != nil {
		t.Fatal(err)
	}
	if err := out.Writer.WriteMultiBuffer(mb(250)); err != nil {
		t.Fatal(err)
	}
	if s.up.Load() != 100 || s.down.Load() != 250 || upStat.Value() != 100 || downStat.Value() != 250 {
		t.Fatalf("shaper up=%d down=%d, stats up=%d down=%d", s.up.Load(), s.down.Load(), upStat.Value(), downStat.Value())
	}
	common.Close(out.Writer)
	time.Sleep(20 * time.Millisecond)
	if s.closed.Load() != 1 {
		t.Fatalf("closing the stats writer must still release the shaper, ran %d times", s.closed.Load())
	}
	buf.ReleaseMulti(must(ur.ReadMultiBuffer()))
	buf.ReleaseMulti(must(dr.ReadMultiBuffer()))
}

type statsCounter struct{ v atomic.Int64 }

func (c *statsCounter) Value() int64      { return c.v.Load() }
func (c *statsCounter) Set(v int64) int64 { return c.v.Swap(v) }
func (c *statsCounter) Add(d int64) int64 { return c.v.Add(d) }

type routeShaper struct {
	testShaper
	dest    net.Destination
	proto   string
	outTag  string
	ruleTag string
}

func (s *routeShaper) OnRoute(target net.Destination, protocol, outboundTag, ruleTag string) {
	s.dest = target
	s.proto = protocol
	s.outTag = outboundTag
	s.ruleTag = ruleTag
}

func TestTimeoutOnlyCarrierCancelDoesNotPrematurelyReleaseShaper(t *testing.T) {
	carrierCtx, cancelCarrier := context.WithCancel(context.Background())
	ctx := session.ContextWithTimeoutOnly(carrierCtx, true)
	s := &testShaper{}
	ur, uw := pipe.New()
	dr, dw := pipe.New()
	in := &transport.Link{Reader: dr, Writer: uw}
	out := &transport.Link{Reader: ur, Writer: dw}
	shapePipes(ctx, s, in, out)

	// Carrier closes while XUDP session continues on a new carrier.
	cancelCarrier()
	time.Sleep(20 * time.Millisecond)
	if s.closed.Load() != 0 {
		t.Fatalf("TimeoutOnly shaper closed prematurely on carrier cancel: closed=%d", s.closed.Load())
	}
	if err := in.Writer.WriteMultiBuffer(mb(64)); err != nil {
		t.Fatal(err)
	}
	if s.up.Load() != 64 {
		t.Fatalf("up=%d, want 64", s.up.Load())
	}
	common.Close(out.Writer)
	if s.closed.Load() != 1 {
		t.Fatalf("Close must run once when downlink pipe closes, ran %d times", s.closed.Load())
	}
	buf.ReleaseMulti(must(ur.ReadMultiBuffer()))
}

func TestNotifyRouteDeliversResolvedRouteSnapshot(t *testing.T) {
	s := &routeShaper{}
	ob := &session.Outbound{
		OriginalTarget: net.TCPDestination(net.ParseAddress("1.1.1.1"), 443),
		Target:         net.TCPDestination(net.ParseAddress("1.1.1.1"), 443),
		RouteTarget:    net.TCPDestination(net.DomainAddress("example.com"), 443),
		Tag:            "exit-jp",
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{ob})
	ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "tls"})
	notifyRoute(ctx, s, "rule-streaming")
	if s.dest.Address.Domain() != "example.com" || s.proto != "tls" || s.outTag != "exit-jp" || s.ruleTag != "rule-streaming" {
		t.Fatalf("unexpected route snapshot: dest=%v proto=%q out=%q rule=%q", s.dest, s.proto, s.outTag, s.ruleTag)
	}
}
