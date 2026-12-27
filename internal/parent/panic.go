package parent

import (
	"log/slog"
	"runtime/debug"
)

// contain keeps a panic from ending the server, and with it everybody else's
// connections. Defer it directly, before everything that must still run, such as
// the unlocks. after, if not nil, is called after a panic: mostly to end the
// connection, because its client waits for an answer that will not come.
func contain(log *slog.Logger, what string, after func()) {
	v := recover()
	if v == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	log.Error("internal error in "+what, "panic", v, "stack", string(debug.Stack()))
	if after != nil {
		after()
	}
}

// drop ends the connection from a goroutine that is not part of a request. The
// read loop notices and cleans up.
func (d *Dispatcher) drop() {
	if d.out != nil && d.out.kill != nil {
		d.out.kill()
	}
}
