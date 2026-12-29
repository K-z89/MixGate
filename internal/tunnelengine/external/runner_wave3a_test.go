package external

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestConsumeLogPipeLongLineDoesNotDeadlock(t *testing.T) {
	longLine := strings.Repeat("x", 200*1024)
	input := "first line\n" + longLine + "\nlast line\npartial tail"
	var lines []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		consumeLogPipe(strings.NewReader(input), func(line string) {
			lines = append(lines, line)
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("consumeLogPipe deadlocked on >64KB line")
	}
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}
	if lines[0] != "first line" || lines[2] != "last line" || lines[3] != "partial tail" {
		t.Fatalf("lines around the long line must survive, got %q %q %q", lines[0], lines[2], lines[3])
	}
	if len(lines[1]) > maxLogLineBytes {
		t.Fatalf("long line must be truncated to %d bytes, got %d", maxLogLineBytes, len(lines[1]))
	}
}

func TestConsumeLogPipeStreamingLongLine(t *testing.T) {
	reader, writer := io.Pipe()
	var lines []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		consumeLogPipe(reader, func(line string) {
			lines = append(lines, line)
		})
	}()
	go func() {
		_, _ = io.WriteString(writer, strings.Repeat("y", 128*1024)+"\nafter\n")
		_ = writer.Close()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("consumeLogPipe blocked the writer on a long line")
	}
	if len(lines) != 2 || lines[1] != "after" {
		t.Fatalf("expected truncated long line then following line, got %d lines", len(lines))
	}
	if len(lines[0]) > maxLogLineBytes {
		t.Fatalf("long line must be truncated, got %d bytes", len(lines[0]))
	}
}
