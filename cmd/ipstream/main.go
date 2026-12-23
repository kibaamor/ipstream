// Package main provides the ipstream command.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/kibaamor/ipstream"
)

// Build metadata. goreleaser injects these through -X main.* ldflags at release
// time (see .goreleaser.yaml), so the names here have to match the ldflags
// there; otherwise a released binary silently reports the defaults.
var (
	version   = "dev"
	gitCommit = "unknown"
	buildDate = "unknown"
)

const (
	homePage = "github.com/kibaamor/ipstream"
	author   = "Kiba Amor"
	license  = "Apache-2.0"
)

// readBufferSize is how much input filterIPs reads at a time.
const readBufferSize = 32 * 1024

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run executes the CLI over the given arguments and streams, and returns the
// process exit code: 0 on success, 1 when reading the input or writing the
// output fails, and 2 for a usage error such as an unknown flag or a stray
// argument.
func run(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("ipstream", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		_, _ = fmt.Fprint(errOut, `Usage: ipstream [OPTION]...

Extract IPv4 and IPv6 addresses from standard input, one per line.

  -h, --help                        display this help and exit
  -v, --version                     output version information and exit
`)
	}

	var showVersion bool

	fs.BoolVar(&showVersion, "v", false, "show version")
	fs.BoolVar(&showVersion, "version", false, "show version")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if showVersion {
		_, _ = fmt.Fprintf(out, "Version: %s\nCommit: %s\nBuild Date: %s\nHome Page: %s\nAuthor: %s\nLicense: %s\n",
			version, gitCommit, buildDate, homePage, author, license)
		return 0
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(errOut, "ipstream: unexpected arguments: %v\n", fs.Args())
		fs.Usage()
		return 2
	}
	if err := filterIPs(in, out); err != nil {
		_, _ = fmt.Fprintf(errOut, "ipstream: %v\n", err)
		return 1
	}
	return 0
}

func filterIPs(in io.Reader, out io.Writer) error {
	emitter := ipLineEmitter{
		out:     out,
		newline: []byte{'\n'},
	}
	streamer := ipstream.NewStreamer(&emitter)

	buf := make([]byte, readBufferSize)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			streamer.Write(buf[:n])
			if e := emitter.Err(); e != nil {
				return e
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read input: %w", err)
		}
	}

	streamer.Flush()
	return emitter.Err()
}

// ipLineEmitter writes each valid address followed by a newline, and drops
// everything else, so the CLI outputs one address per line.
//
// Handler has no error return, so a write failure cannot be reported where it
// happens. The first error is latched here and later segments are dropped;
// filterIPs checks Err after every Write, so a failed write stops the read loop
// instead of consuming the rest of the input.
type ipLineEmitter struct {
	out     io.Writer
	newline []byte
	err     error
}

func (e *ipLineEmitter) Handle(raw []byte, addr netip.Addr) {
	if !addr.IsValid() || e.err != nil {
		return
	}
	if _, err := e.out.Write(raw); err != nil {
		e.err = err
		return
	}
	_, e.err = e.out.Write(e.newline)
}

func (e *ipLineEmitter) Err() error {
	if e.err == nil {
		return nil
	}
	return fmt.Errorf("write output: %w", e.err)
}
