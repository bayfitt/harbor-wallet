package main

import (
    "context"
    "fmt"
    "os"
    "time"

    "tailscale.com/derp"
    "tailscale.com/derp/derphttp"
    "tailscale.com/net/netmon"
    "tailscale.com/types/key"
    "go4.org/mem"
)

func main() {
    var raw [32]byte
    for i := range raw { raw[i] = 3 }
    private := key.NodePrivateFromRaw32(mem.B(raw[:]))
    serverURL := "http://127.0.0.1:" + os.Args[1] + "/derp"
    client, err := derphttp.NewClient(private, serverURL, func(string, ...any) {}, netmon.NewStatic())
    if err != nil { panic(err) }
    defer client.Close()
    client.SetCanAckPings(true)
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    if err := client.Connect(ctx); err != nil { panic(err) }
    if err := client.SendPing([8]byte{'G','O','-','O','R','A','C','L'}); err != nil { panic(err) }
    sawInfo, sawPong := false, false
    for i := 0; i < 4 && !sawPong; i++ {
        msg, err := client.Recv()
        if err != nil { panic(err) }
        switch value := msg.(type) {
        case derp.ServerInfoMessage:
            sawInfo = true
            fmt.Printf("SERVER_INFO rate=%d burst=%d\n", value.TokenBucketBytesPerSecond, value.TokenBucketBytesBurst)
        case derp.PongMessage:
            sawPong = value == derp.PongMessage{'G','O','-','O','R','A','C','L'}
            fmt.Printf("PONG authenticated=%v\n", sawPong)
        default:
            fmt.Printf("OTHER %T\n", msg)
        }
    }
    if !sawInfo || !sawPong { panic(fmt.Sprintf("missing handshake/pong: info=%v pong=%v", sawInfo, sawPong)) }
    fmt.Println("GO_DERP_HTTP_ORACLE_OK")
}
