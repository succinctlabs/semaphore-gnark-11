package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type progress struct {
	start                        time.Time
	done, total, base, since, at atomic.Int64
	stopping, stopped            chan struct{}
	once                         sync.Once
}

func startProgress(total int64) *progress {
	p := &progress{start: time.Now(), stopping: make(chan struct{}), stopped: make(chan struct{})}
	p.total.Store(total)
	// Scripts and the dashboard read the output, so only a terminal gets the bar.
	if info, err := os.Stderr.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		close(p.stopped)
		return p
	}
	go func() {
		defer close(p.stopped)
		width := 0
		draw := func(end string) {
			elapsed := time.Since(p.start)
			at := time.Duration(p.at.Load())
			if at == 0 {
				at = elapsed
			}
			text := line(p.done.Load(), p.total.Load(), p.base.Load(), elapsed, at-time.Duration(p.since.Load()), elapsed-at)
			fmt.Fprintf(os.Stderr, "\r%-*s%s", width, text, end)
			width = len(text)
		}
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				draw("")
			case <-p.stopping:
				draw("\n")
				return
			}
		}
	}()
	return p
}

func (p *progress) Write(b []byte) (int, error) {
	p.done.Add(int64(len(b)))
	return len(b), nil
}

type progressWriterAt struct {
	io.WriterAt
	bar *progress
}

func (w progressWriterAt) WriteAt(b []byte, offset int64) (int, error) {
	n, err := w.WriterAt.WriteAt(b, offset)
	w.bar.done.Add(int64(n))
	return n, err
}

func (p *progress) Set(done, total int64) {
	now := int64(time.Since(p.start))
	// The time left follows the speed after the first report. The start before it can be much slower.
	if p.base.CompareAndSwap(0, done) {
		p.since.Store(now)
	}
	p.at.Store(now)
	p.done.Store(done)
	p.total.Store(total)
}

func (p *progress) Stop() {
	p.once.Do(func() { close(p.stopping) })
	<-p.stopped
}

func line(done, total, base int64, elapsed, measured, sinceReport time.Duration) string {
	unit, name := 1e3, "kB"
	if size := max(done, total); size >= 1e9 {
		unit, name = 1e9, "GB"
	} else if size >= 1e6 {
		unit, name = 1e6, "MB"
	}
	seconds := elapsed.Round(time.Second)
	if total <= 0 && done <= 0 {
		return fmt.Sprintf("%s elapsed", seconds)
	}
	if total <= 0 {
		return fmt.Sprintf("%.1f %s in %s", float64(done)/unit, name, seconds)
	}
	percent := int(min(done, total) * 100 / total)
	text := fmt.Sprintf("%3d%% [%-20s] %.1f/%.1f %s in %s", percent, strings.Repeat("=", percent/5), float64(done)/unit, float64(total)/unit, name, seconds)
	if base < done && done < total {
		left := time.Duration(float64(measured)*float64(total-done)/float64(done-base)) - sinceReport
		text += fmt.Sprintf(", %s left", max(left, 0).Round(time.Second))
	}
	return text
}
