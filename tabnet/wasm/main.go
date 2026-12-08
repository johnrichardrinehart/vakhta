//go:build js && wasm

package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"syscall/js"
)

type relaySession struct {
	ws        js.Value
	maxBytes  uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	closed    atomic.Bool
}

var (
	sessionsMu sync.Mutex
	sessions   = map[uint64]*relaySession{}
	nextSessID atomic.Uint64
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", "0.1.0-go-wasm")
	api.Set("encodeUdpFrame", js.FuncOf(jsEncodeUdpFrame))
	api.Set("decodeUdpFrame", js.FuncOf(jsDecodeUdpFrame))
	api.Set("connectBlindRelay", js.FuncOf(jsConnectBlindRelay))
	api.Set("closeAll", js.FuncOf(jsCloseAll))

	js.Global().Set("vakhtaTabnet", api)
	if onReady := js.Global().Get("__vakhtaTabnetReady"); onReady.Type() == js.TypeFunction {
		onReady.Invoke(api)
	}

	// Keep the WASM runtime alive for the lifetime of the browser tab.
	select {}
}

func jsError(msg string) js.Value {
	obj := js.Global().Get("Object").New()
	obj.Set("error", msg)
	return obj
}

func jsEncodeUdpFrame(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsError("encodeUdpFrame(ipv4, port, payloadUint8Array) requires 3 arguments")
	}
	ip := args[0].String()
	portInt := args[1].Int()
	if portInt <= 0 || portInt > 65535 {
		return jsError("port must be in 1..=65535")
	}
	src := args[2]
	payload := make([]byte, src.Get("byteLength").Int())
	js.CopyBytesToGo(payload, src)

	frame, err := EncodeUdpFrame(ip, uint16(portInt), payload)
	if err != nil {
		return jsError(err.Error())
	}
	out := js.Global().Get("Uint8Array").New(len(frame))
	js.CopyBytesToJS(out, frame)
	return out
}

func jsDecodeUdpFrame(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsError("decodeUdpFrame(frameUint8Array) requires 1 argument")
	}
	src := args[0]
	raw := make([]byte, src.Get("byteLength").Int())
	js.CopyBytesToGo(raw, src)

	ip, port, payload, err := DecodeUdpFrame(raw)
	if err != nil {
		return jsError(err.Error())
	}
	outPayload := js.Global().Get("Uint8Array").New(len(payload))
	js.CopyBytesToJS(outPayload, payload)

	obj := js.Global().Get("Object").New()
	obj.Set("ip", ip)
	obj.Set("port", int(port))
	obj.Set("payload", outPayload)
	return obj
}

func (s *relaySession) metricsJS() js.Value {
	m := js.Global().Get("Object").New()
	m.Set("txBytes", float64(s.txBytes.Load()))
	m.Set("rxBytes", float64(s.rxBytes.Load()))
	m.Set("txPackets", float64(s.txPackets.Load()))
	m.Set("rxPackets", float64(s.rxPackets.Load()))
	m.Set("maxBytes", float64(s.maxBytes))
	m.Set("closed", s.closed.Load())
	return m
}

func jsConnectBlindRelay(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsError("connectBlindRelay(wsUrl, maxBytes, callbacks) requires 3 arguments")
	}
	wsURL := args[0].String()
	maxBytes := uint64(args[1].Float())
	callbacks := args[2]

	emitStatus := func(state, detail string) {
		if fn := callbacks.Get("onStatus"); fn.Type() == js.TypeFunction {
			fn.Invoke(state, detail)
		}
	}
	emitMetrics := func(s *relaySession) {
		if fn := callbacks.Get("onMetrics"); fn.Type() == js.TypeFunction {
			fn.Invoke(s.metricsJS())
		}
	}

	wsCtor := js.Global().Get("WebSocket")
	if wsCtor.IsUndefined() {
		return jsError("WebSocket API is unavailable in this runtime")
	}

	ws := wsCtor.New(wsURL)
	ws.Set("binaryType", "arraybuffer")

	id := nextSessID.Add(1)
	sess := &relaySession{
		ws:       ws,
		maxBytes: maxBytes,
	}
	sessionsMu.Lock()
	sessions[id] = sess
	sessionsMu.Unlock()

	emitStatus("connecting", wsURL)

	ws.Call("addEventListener", "open", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		emitStatus("connected", "blind WS-to-UDP relay open")
		emitMetrics(sess)
		return nil
	}))

	ws.Call("addEventListener", "message", js.FuncOf(func(_ js.Value, evArgs []js.Value) any {
		if len(evArgs) == 0 {
			return nil
		}
		data := evArgs[0].Get("data")
		arr := js.Global().Get("Uint8Array").New(data)
		raw := make([]byte, arr.Get("byteLength").Int())
		js.CopyBytesToGo(raw, arr)

		ip, port, payload, err := DecodeUdpFrame(raw)
		if err != nil {
			emitStatus("error", fmt.Sprintf("invalid inbound UDP frame: %v", err))
			return nil
		}
		sess.rxBytes.Add(uint64(len(payload)))
		sess.rxPackets.Add(1)
		emitMetrics(sess)

		if fn := callbacks.Get("onFrame"); fn.Type() == js.TypeFunction {
			outPayload := js.Global().Get("Uint8Array").New(len(payload))
			js.CopyBytesToJS(outPayload, payload)
			fn.Invoke(ip, int(port), outPayload)
		}
		return nil
	}))

	ws.Call("addEventListener", "error", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		emitStatus("error", "WebSocket transport error")
		return nil
	}))

	ws.Call("addEventListener", "close", js.FuncOf(func(_ js.Value, evArgs []js.Value) any {
		sess.closed.Store(true)
		sessionsMu.Lock()
		delete(sessions, id)
		sessionsMu.Unlock()
		reason := "closed"
		if len(evArgs) > 0 {
			code := evArgs[0].Get("code").Int()
			txt := evArgs[0].Get("reason").String()
			if txt != "" {
				reason = fmt.Sprintf("code %d (%s)", code, txt)
			} else {
				reason = fmt.Sprintf("code %d", code)
			}
		}
		emitStatus("closed", reason)
		emitMetrics(sess)
		return nil
	}))

	handle := js.Global().Get("Object").New()
	handle.Set("id", float64(id))
	handle.Set("metrics", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return sess.metricsJS()
	}))
	handle.Set("send", js.FuncOf(func(_ js.Value, sendArgs []js.Value) any {
		if sess.closed.Load() {
			return jsError("relay session is closed")
		}
		if len(sendArgs) < 3 {
			return jsError("send(ipv4, port, payloadUint8Array) requires 3 arguments")
		}
		ip := sendArgs[0].String()
		portInt := sendArgs[1].Int()
		if portInt <= 0 || portInt > 65535 {
			return jsError("port must be in 1..=65535")
		}
		src := sendArgs[2]
		payload := make([]byte, src.Get("byteLength").Int())
		js.CopyBytesToGo(payload, src)

		frame, err := EncodeUdpFrame(ip, uint16(portInt), payload)
		if err != nil {
			return jsError(err.Error())
		}
		out := js.Global().Get("Uint8Array").New(len(frame))
		js.CopyBytesToJS(out, frame)
		ws.Call("send", out.Get("buffer"))

		sess.txBytes.Add(uint64(len(payload)))
		sess.txPackets.Add(1)
		emitMetrics(sess)
		return js.ValueOf(true)
	}))
	handle.Set("close", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		if sess.closed.Swap(true) {
			return nil
		}
		ws.Call("close", 1000, "tabnet client closed")
		return nil
	}))
	return handle
}

func jsCloseAll(_ js.Value, _ []js.Value) any {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	for id, sess := range sessions {
		if !sess.closed.Swap(true) {
			sess.ws.Call("close", 1000, "tab closing")
		}
		delete(sessions, id)
	}
	return js.ValueOf(true)
}
