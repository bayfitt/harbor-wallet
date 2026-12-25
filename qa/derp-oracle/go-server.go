package main

import (
    "fmt"
    "net"
    "net/http"

    "tailscale.com/derp/derpserver"
    "tailscale.com/types/key"
    "go4.org/mem"
)

func main() {
    var raw [32]byte
    for i := range raw { raw[i] = 1 }
    private := key.NodePrivateFromRaw32(mem.B(raw[:]))
    server := derpserver.New(private, func(string, ...any) {})
    mux := http.NewServeMux()
    mux.Handle("/derp", derpserver.Handler(server))
    listener, err := net.Listen("tcp", "127.0.0.1:0")
    if err != nil { panic(err) }
    fmt.Println("READY", listener.Addr().String())
    if err := http.Serve(listener, mux); err != nil { panic(err) }
}
