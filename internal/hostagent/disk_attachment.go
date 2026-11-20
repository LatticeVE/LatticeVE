package hostagent

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ObserveLibvirtDiskUsers returns active system-libvirt domains that reference
// the trusted local disk path. An empty list is never proof that it is unused.
func ObserveLibvirtDiskUsers(ctx context.Context, path string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return observeLibvirtDiskUsers(ctx, path, readSystemLibvirt)
}

func observeLibvirtDiskUsers(ctx context.Context, path string, read func(context.Context, ...string) ([]byte, error)) ([]string, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("disk path must be absolute")
	}
	target, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !target.Mode().IsRegular() {
		return nil, errors.New("disk path must name a regular file")
	}
	list, err := read(ctx, "list", "--uuid")
	if err != nil {
		return nil, err
	}
	var users []string
	var scanErr error
	for _, id := range strings.Fields(string(list)) {
		if !validUUID(id) {
			return nil, errors.New("libvirt returned an invalid domain ID")
		}
		document, err := read(ctx, "dumpxml", id)
		if err != nil {
			scanErr = errors.Join(scanErr, fmt.Errorf("inspect domain %s: %w", id, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		sources, err := localDiskSources(document)
		if err != nil {
			scanErr = errors.Join(scanErr, fmt.Errorf("inspect disk sources for domain %s: %w", id, err))
			continue
		}
		for _, source := range sources {
			if filepath.Clean(source) == filepath.Clean(path) {
				users = append(users, id)
				break
			}
			info, err := os.Stat(source)
			if err != nil {
				scanErr = errors.Join(scanErr, fmt.Errorf("resolve disk source for domain %s: %w", id, err))
				continue
			}
			if os.SameFile(target, info) {
				users = append(users, id)
				break
			}
		}
	}
	return users, scanErr
}

func localDiskSources(document []byte) ([]string, error) {
	decoder := xml.NewDecoder(bytes.NewReader(document))
	var stack []xml.Name
	var sources []string
	seenDomain := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if !seenDomain || len(stack) != 0 {
				return nil, errors.New("incomplete libvirt domain XML")
			}
			return sources, nil
		}
		if err != nil {
			return nil, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			if len(stack) == 0 {
				if seenDomain || element.Name != (xml.Name{Local: "domain"}) {
					return nil, errors.New("unexpected libvirt XML root")
				}
				seenDomain = true
			}
			stack = append(stack, element.Name)
			if len(stack) > 3 && stack[1] == (xml.Name{Local: "devices"}) && stack[2] == (xml.Name{Local: "disk"}) &&
				element.Name == (xml.Name{Local: "source"}) {
				for _, attr := range element.Attr {
					if attr.Name == (xml.Name{Local: "file"}) && attr.Value != "" {
						if !filepath.IsAbs(attr.Value) {
							return nil, errors.New("relative libvirt disk source")
						}
						sources = append(sources, attr.Value)
					}
				}
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
}

func readSystemLibvirt(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "virsh", append([]string{"--readonly", "--connect", "qemu:///system"}, args...)...)
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	const limit = 2 << 20
	data, readErr := io.ReadAll(io.LimitReader(output, limit+1))
	if readErr != nil || len(data) > limit {
		cancel()
		_ = cmd.Wait()
		if readErr != nil {
			return nil, readErr
		}
		return nil, errors.New("libvirt response exceeded size limit")
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return data, nil
}
