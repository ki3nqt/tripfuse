// Closed-loop HTTP load over keep-alive connections.
// load -addr 127.0.0.1:8080 -c 16 -d 5s request.txt
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

func dial(addr string) net.Conn {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
	return c
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "")
	conns := flag.Int("c", 16, "connections")
	dur := flag.Duration("d", 5*time.Second, "duration")
	flag.Parse()
	raw, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		panic(err)
	}
	var mu sync.Mutex
	var all []time.Duration
	codes := map[int]int{}
	var wg sync.WaitGroup
	end := time.Now().Add(*dur)
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := dial(*addr)
			r := bufio.NewReader(c)
			var lat []time.Duration
			own := map[int]int{}
			for time.Now().Before(end) {
				t := time.Now()
				io.Copy(c, bytes.NewReader(raw))
				resp, err := http.ReadResponse(r, nil)
				if err != nil {
					panic(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				lat = append(lat, time.Since(t))
				own[resp.StatusCode]++
				if resp.Close {
					c.Close()
					c = dial(*addr)
					r = bufio.NewReader(c)
				}
			}
			mu.Lock()
			all = append(all, lat...)
			for k, v := range own {
				codes[k] += v
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(all) == 0 {
		fmt.Fprintln(os.Stderr, "load: no request finished in time")
		os.Exit(1)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	fmt.Printf("%d %.3f %.3f %v\n", int(float64(len(all))/dur.Seconds()),
		all[len(all)/2].Seconds()*1000, all[len(all)*99/100].Seconds()*1000, codes)
}
