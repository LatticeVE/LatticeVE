package lvecli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/version"
	"golang.org/x/term"
)

// App encapsulates CLI IO and hooks so commands can be unit tested cleanly.
type App struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	IsTTY   func() bool
	ExecSSH func(ctx context.Context, args []string) error
}

// NewApp creates an App wired to standard OS streams and the system ssh binary.
func NewApp() *App {
	app := &App{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		IsTTY: func() bool {
			return term.IsTerminal(int(os.Stdin.Fd()))
		},
	}
	app.ExecSSH = func(ctx context.Context, args []string) error {
		cmd := exec.CommandContext(ctx, "ssh", args...)
		cmd.Stdin = app.Stdin
		cmd.Stdout = app.Stdout
		cmd.Stderr = app.Stderr
		return cmd.Run()
	}
	return app
}

func (a *App) printJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) newTabWriter() *tabwriter.Writer {
	return tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
}

func formatBytes(b int64) string {
	const (
		gib = int64(1 << 30)
		mib = int64(1 << 20)
	)
	switch {
	case b >= gib && b%gib == 0:
		return fmt.Sprintf("%d GiB", b/gib)
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%d MiB", b/mib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func parseGlobalFlags(args []string) (GlobalFlags, []string, error) {
	var g GlobalFlags
	var rest []string
	seenCommand := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			if !seenCommand {
				seenCommand = true
			}
			rest = append(rest, arg)
			continue
		}
		key := arg
		val := ""
		hasEq := false
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			key = arg[:eq]
			val = arg[eq+1:]
			hasEq = true
		}
		next := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", key)
			}
			i++
			return args[i], nil
		}
		switch key {
		case "--config":
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.ConfigPath = v
		case "--context", "-c":
			if key == "-c" && seenCommand {
				rest = append(rest, arg)
				continue
			}
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.Context = v
		case "--endpoint":
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.Endpoint = v
		case "--api-key":
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.APIKey = v
		case "--project", "-p":
			if key == "-p" && seenCommand {
				rest = append(rest, arg)
				continue
			}
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.Project = v
		case "--ca-file":
			v, err := next()
			if err != nil {
				return g, nil, err
			}
			g.CAFile = v
		case "--insecure":
			g.HasInsec = true
			if hasEq {
				g.Insecure = val == "true" || val == "1"
			} else {
				g.Insecure = true
			}
		case "--allow-http":
			g.AllowHTTP = true
			if hasEq {
				g.AllowHTTP = val == "true" || val == "1"
			}
		case "--json":
			g.JSON = true
		default:
			rest = append(rest, arg)
		}
	}
	return g, rest, nil
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func (a *App) printRootUsage() {
	fmt.Fprint(a.Stderr, `lve — LatticeVE operator CLI

Usage:
  lve [global flags] <command> [subcommand] [flags]

Global flags:
  --config PATH       Path to CLI config file (default: ~/.config/latticeve/config.json)
  --context, -c NAME  Override active context
  --endpoint URL      Override controller URL (env: LVE_ENDPOINT)
  --api-key KEY       Override API key (env: LVE_API_KEY)
  --project, -p REF   Override project ID or name (env: LVE_PROJECT)
  --ca-file PATH      Custom CA PEM bundle (env: LVE_CA_FILE)
  --insecure          Skip TLS certificate verification
  --allow-http        Allow plaintext HTTP to non-loopback controllers (env: LVE_ALLOW_HTTP)
  --json              Emit machine-readable JSON output

Commands:
  login       Authenticate and save a named controller context
  context     Manage saved controller contexts
  project     List accessible projects
  vm          Manage virtual machines (list, get, create, clone, create-template, start, stop, delete, console, ssh)
  snapshot    Manage VM snapshots (list, clone, create-template)
  k3s         Manage K3s clusters (list, kubeconfig, replace-node, pool, csi-manifest)
  template    Manage templates (list, upload)
  dns         Manage VPC internal DNS records (list, add, delete)
  pci         Inspect passthrough-enabled PCI/GPU devices
  backup      Manage off-cluster backup targets (target list/create/test/delete)
  version     Print CLI version information
  help        Show help for lve
`)
}

// Run executes the CLI command line and returns an error on failure.
func (a *App) Run(ctx context.Context, args []string) (err error) {
	defer func() {
		if errors.Is(err, flag.ErrHelp) {
			err = nil
		}
	}()
	g, rest, err := parseGlobalFlags(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		a.printRootUsage()
		return nil
	}
	cmd := rest[0]
	subArgs := rest[1:]

	switch cmd {
	case "help", "-h", "--help":
		a.printRootUsage()
		return nil
	case "version":
		return a.cmdVersion(g, subArgs)
	case "login":
		return a.cmdLogin(ctx, g, subArgs)
	case "context", "ctx":
		return a.cmdContext(g, subArgs)
	case "project", "projects":
		return a.cmdProject(ctx, g, subArgs)
	case "vm", "vms":
		return a.cmdVM(ctx, g, subArgs)
	case "snapshot", "snapshots":
		return a.cmdSnapshot(ctx, g, subArgs)
	case "k3s":
		return a.cmdK3s(ctx, g, subArgs)
	case "template", "templates":
		return a.cmdTemplate(ctx, g, subArgs)
	case "dns":
		return a.cmdDNS(ctx, g, subArgs)
	case "pci":
		return a.cmdPCI(ctx, g, subArgs)
	case "backup":
		return a.cmdBackup(ctx, g, subArgs)
	default:
		return fmt.Errorf("unknown command %q (run `lve help` for usage)", cmd)
	}
}

func (a *App) loadClient(g GlobalFlags) (*Config, EffectiveOptions, *Client, error) {
	cfgPath := strings.TrimSpace(g.ConfigPath)
	if cfgPath == "" {
		cfgPath = ConfigPath()
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, EffectiveOptions{}, nil, err
	}
	opts := ResolveOptions(cfg, g)
	client, err := NewClient(opts.Endpoint, opts.APIKey, opts.CAFile, opts.Insecure, opts.AllowHTTP)
	if err != nil {
		return nil, opts, nil, err
	}
	return cfg, opts, client, nil
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	return fs
}

func (a *App) cmdVersion(g GlobalFlags, args []string) error {
	fs := a.newFlagSet("lve version")
	asJSON := fs.Bool("json", g.JSON, "Print version as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *asJSON {
		return a.printJSON(map[string]string{
			"version":    version.Version,
			"commit":     version.Commit,
			"build_date": version.BuildDate,
		})
	}
	fmt.Fprintln(a.Stdout, version.Format("lve"))
	return nil
}

func (a *App) cmdLogin(ctx context.Context, g GlobalFlags, args []string) error {
	fs := a.newFlagSet("lve login")
	endpoint := fs.String("endpoint", g.Endpoint, "Controller base URL (e.g. https://cloud.example.com:8443)")
	apiKey := fs.String("api-key", g.APIKey, "API key (lve_ak_...) or bearer token")
	apiKeyStdin := fs.Bool("api-key-stdin", false, "Read API key from stdin")
	ctxName := fs.String("context", g.Context, "Context name to save (default: active or 'default')")
	project := fs.String("project", g.Project, "Default project ID or name")
	caFile := fs.String("ca-file", g.CAFile, "PEM CA bundle file for verifying the controller")
	insecure := fs.Bool("insecure", g.Insecure, "Skip TLS certificate verification")
	allowHTTP := fs.Bool("allow-http", g.AllowHTTP, "Allow plaintext HTTP to non-loopback controllers")
	asJSON := fs.Bool("json", g.JSON, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfgPath := strings.TrimSpace(g.ConfigPath)
	if cfgPath == "" {
		cfgPath = ConfigPath()
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(*ctxName)
	if name == "" {
		name = cfg.CurrentContext
	}
	if name == "" {
		name = DefaultContextName
	}

	ep := strings.TrimRight(strings.TrimSpace(*endpoint), "/")
	if ep == "" {
		ep = firstEnv("LVE_ENDPOINT", "LATTICEVE_ENDPOINT")
	}
	key := strings.TrimSpace(*apiKey)
	if *apiKeyStdin {
		raw, err := io.ReadAll(io.LimitReader(a.Stdin, 4096))
		if err != nil {
			return fmt.Errorf("read API key from stdin: %w", err)
		}
		key = strings.TrimSpace(string(raw))
	}
	if key == "" {
		key = firstEnv("LVE_API_KEY", "LATTICEVE_API_KEY")
	}
	if key == "" && a.IsTTY != nil && a.IsTTY() {
		fmt.Fprint(a.Stderr, "API key: ")
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(a.Stderr)
		if err != nil {
			return fmt.Errorf("read API key: %w", err)
		}
		key = strings.TrimSpace(string(raw))
	}

	client, err := NewClient(ep, key, *caFile, *insecure, *allowHTTP)
	if err != nil {
		return err
	}
	me, err := client.AuthMe(ctx)
	if err != nil {
		return fmt.Errorf("verify credentials against %s: %w", ep, err)
	}

	projectID := strings.TrimSpace(*project)
	if projectID != "" {
		projectID, err = client.ResolveProjectID(ctx, projectID)
		if err != nil {
			return err
		}
	} else if projects, pErr := client.ListProjects(ctx); pErr == nil && len(projects) == 1 {
		projectID = projects[0].ID
	}

	cfg.Contexts[name] = &ContextConfig{
		Endpoint:  ep,
		APIKey:    key,
		ProjectID: projectID,
		CAFile:    strings.TrimSpace(*caFile),
		Insecure:  *insecure,
		AllowHTTP: *allowHTTP,
	}
	cfg.CurrentContext = name
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return err
	}
	if *asJSON {
		return a.printJSON(map[string]any{
			"context":      name,
			"endpoint":     ep,
			"project_id":   projectID,
			"subject":      me.Subject,
			"capabilities": me.Capabilities,
			"config_path":  cfgPath,
		})
	}
	fmt.Fprintf(a.Stdout, "Logged in as %s on context %q (%s)\n", me.Subject, name, ep)
	if projectID != "" {
		fmt.Fprintf(a.Stdout, "Default project: %s\n", projectID)
	}
	fmt.Fprintf(a.Stdout, "Saved config: %s\n", cfgPath)
	return nil
}

func (a *App) cmdContext(g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve context [list|current|use|set-project|delete] ...")
		return nil
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
		args = args[1:]
	}
	cfgPath := strings.TrimSpace(g.ConfigPath)
	if cfgPath == "" {
		cfgPath = ConfigPath()
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return err
	}

	switch sub {
	case "list", "ls":
		names := cfg.SortedContextNames()
		if g.JSON {
			type contextSummary struct {
				Endpoint         string `json:"endpoint"`
				ProjectID        string `json:"project_id,omitempty"`
				CAFile           string `json:"ca_file,omitempty"`
				Insecure         bool   `json:"insecure,omitempty"`
				AllowHTTP        bool   `json:"allow_http,omitempty"`
				APIKeyConfigured bool   `json:"api_key_configured"`
			}
			summaries := make(map[string]contextSummary, len(cfg.Contexts))
			for name, c := range cfg.Contexts {
				if c == nil {
					continue
				}
				summaries[name] = contextSummary{
					Endpoint:         c.Endpoint,
					ProjectID:        c.ProjectID,
					CAFile:           c.CAFile,
					Insecure:         c.Insecure,
					AllowHTTP:        c.AllowHTTP,
					APIKeyConfigured: c.APIKey != "",
				}
			}
			return a.printJSON(map[string]any{
				"current_context": cfg.CurrentContext,
				"contexts":        summaries,
			})
		}
		if len(names) == 0 {
			fmt.Fprintln(a.Stdout, "No contexts configured. Run `lve login --endpoint <url>` to add one.")
			return nil
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "CURRENT\tNAME\tENDPOINT\tPROJECT")
		for _, n := range names {
			c := cfg.Contexts[n]
			mark := ""
			if n == cfg.CurrentContext {
				mark = "*"
			}
			proj := c.ProjectID
			if proj == "" {
				proj = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", mark, n, c.Endpoint, proj)
		}
		return tw.Flush()
	case "current":
		if cfg.CurrentContext == "" {
			return errors.New("no active context")
		}
		fmt.Fprintln(a.Stdout, cfg.CurrentContext)
		return nil
	case "use":
		if len(args) != 1 {
			return errors.New("usage: lve context use <name>")
		}
		name := strings.TrimSpace(args[0])
		if _, ok := cfg.Contexts[name]; !ok {
			return fmt.Errorf("context %q not found", name)
		}
		cfg.CurrentContext = name
		if err := SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Switched to context %q\n", name)
		return nil
	case "set-project":
		if len(args) != 1 {
			return errors.New("usage: lve context set-project <project-id-or-name>")
		}
		name := cfg.CurrentContext
		if g.Context != "" {
			name = g.Context
		}
		saved, ok := cfg.Contexts[name]
		if !ok {
			return fmt.Errorf("context %q not found", name)
		}
		allowHTTP := saved.AllowHTTP || g.AllowHTTP || firstEnv("LVE_ALLOW_HTTP", "LATTICEVE_ALLOW_HTTP") == "true"
		client, err := NewClient(saved.Endpoint, saved.APIKey, saved.CAFile, saved.Insecure, allowHTTP)
		if err != nil {
			return err
		}
		projectID, err := client.ResolveProjectID(context.Background(), args[0])
		if err != nil {
			return err
		}
		saved.ProjectID = projectID
		if err := SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Set default project for context %q to %s\n", name, projectID)
		return nil
	case "delete", "rm":
		if len(args) != 1 {
			return errors.New("usage: lve context delete <name>")
		}
		name := strings.TrimSpace(args[0])
		if _, ok := cfg.Contexts[name]; !ok {
			return fmt.Errorf("context %q not found", name)
		}
		delete(cfg.Contexts, name)
		if cfg.CurrentContext == name {
			remaining := cfg.SortedContextNames()
			if len(remaining) > 0 {
				cfg.CurrentContext = remaining[0]
			} else {
				cfg.CurrentContext = ""
			}
		}
		if err := SaveConfig(cfgPath, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Deleted context %q\n", name)
		return nil
	default:
		return fmt.Errorf("unknown context subcommand %q (expected list, current, use, set-project, delete)", sub)
	}
}

func (a *App) cmdProject(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve project [list]")
		return nil
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	if sub != "list" && sub != "ls" {
		return fmt.Errorf("unknown project subcommand %q (expected list)", sub)
	}
	_, _, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projects, err := client.ListProjects(ctx)
	if err != nil {
		return err
	}
	if g.JSON {
		return a.printJSON(projects)
	}
	tw := a.newTabWriter()
	fmt.Fprintln(tw, "ID\tNAME\tSTATE")
	for _, p := range projects {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", p.ID, p.Name, p.State)
	}
	return tw.Flush()
}

func (a *App) cmdVM(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve vm <list|get|create|start|stop|delete|console|ssh> ...")
		return nil
	}
	if len(args) == 0 {
		return errors.New("usage: lve vm <list|get|create|start|stop|delete|console|ssh> ...")
	}
	sub := args[0]
	rest := args[1:]
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}

	switch sub {
	case "list", "ls":
		vms, err := client.ListVMs(ctx, projectID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(vms)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tSTATE\tRUNTIME\tVCPU\tMEMORY\tDISK\tHOST")
		for _, vm := range vms {
			host := "-"
			if vm.HostID != "" {
				host = shortID(vm.HostID)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				shortID(vm.ID), vm.Name, vm.State, vm.Runtime, vm.CPUs,
				formatBytes(vm.MemoryBytes), formatBytes(vm.RootDiskBytes), host)
		}
		return tw.Flush()

	case "get":
		if len(rest) != 1 {
			return errors.New("usage: lve vm get <vm-id-or-name>")
		}
		vm, err := client.ResolveVM(ctx, projectID, rest[0])
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(vm)
		}
		nics, _ := client.ListVMNICs(ctx, projectID, vm.ID)
		pci, _ := client.ListVMPCIDevices(ctx, projectID, vm.ID)
		tw := a.newTabWriter()
		fmt.Fprintf(tw, "ID:\t%s\nName:\t%s\nState:\t%s\nRuntime:\t%s\nCPUs:\t%d\nMemory:\t%s\nRoot Disk:\t%s\n",
			vm.ID, vm.Name, vm.State, vm.Runtime, vm.CPUs, formatBytes(vm.MemoryBytes), formatBytes(vm.RootDiskBytes))
		if vm.HostID != "" {
			fmt.Fprintf(tw, "Host:\t%s\n", vm.HostID)
		}
		if vm.Firmware != "" {
			fmt.Fprintf(tw, "Firmware:\t%s\n", vm.Firmware)
		}
		for i, n := range nics {
			fmt.Fprintf(tw, "NIC %d:\t%s ips=%s fip=%s\n", i, n.MAC, strings.Join(n.IPAddresses, ","), n.FloatingIP)
		}
		for _, d := range pci {
			fmt.Fprintf(tw, "PCI:\t%s %s (%s)\n", d.PCIAddress, d.DeviceName, d.DeviceType)
		}
		return tw.Flush()

	case "create":
		fs := a.newFlagSet("lve vm create")
		tplRef := fs.String("template", "", "Template ID or name")
		isoRef := fs.String("iso", "", "Boot ISO UUID")
		offRef := fs.String("instance-type", "", "Instance type ID or name")
		netRef := fs.String("network", "", "Network ID or name")
		sshKeyRef := fs.String("ssh-key", "", "SSH key ID or name")
		poolID := fs.String("storage-pool", "", "Storage pool UUID")
		firmware := fs.String("firmware", "", "Guest firmware (bios, uefi, uefi_secure)")
		tpm := fs.Bool("tpm", false, "Enable emulated vTPM 2.0")
		rootDiskGiB := fs.Int64("root-disk-gb", 0, "Custom root disk size in GiB")
		pciList := fs.String("pci-device", "", "Comma-separated PCI device UUIDs")
		userDataFile := fs.String("user-data-file", "", "Path to cloud-init user-data file")
		wait := fs.Bool("wait", false, "Wait for VM creation job to finish")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve vm create <name> --template <tpl> --instance-type <type> [flags]")
		}
		vmName := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if *tplRef == "" && *isoRef == "" {
			return errors.New("one of --template or --iso is required")
		}
		if *offRef == "" {
			return errors.New("--instance-type is required")
		}

		req := VMCreateRequest{
			Name:          vmName,
			StoragePoolID: strings.TrimSpace(*poolID),
			Firmware:      strings.TrimSpace(*firmware),
		}
		if *tpm {
			v := true
			req.TPMEnabled = &v
		}
		if *rootDiskGiB > 0 {
			req.RootDiskBytes = *rootDiskGiB << 30
		}
		if *tplRef != "" {
			tpl, err := client.ResolveTemplate(ctx, projectID, *tplRef)
			if err != nil {
				return err
			}
			req.TemplateID = tpl.ID
		}
		if *isoRef != "" {
			req.ISOID = strings.TrimSpace(*isoRef)
		}
		off, err := client.ResolveOffering(ctx, projectID, *offRef)
		if err != nil {
			return err
		}
		req.OfferingID = off.ID
		if *netRef != "" {
			netObj, err := client.ResolveNetwork(ctx, projectID, *netRef)
			if err != nil {
				return err
			}
			req.NetworkID = netObj.ID
		}
		if *sshKeyRef != "" {
			keyObj, err := client.ResolveSSHKey(ctx, projectID, *sshKeyRef)
			if err != nil {
				return err
			}
			req.SSHKeyIDs = []string{keyObj.ID}
		}
		if *pciList != "" {
			for _, id := range strings.Split(*pciList, ",") {
				if trimmed := strings.TrimSpace(id); trimmed != "" {
					req.PCIDeviceIDs = append(req.PCIDeviceIDs, trimmed)
				}
			}
		}
		if *userDataFile != "" {
			raw, err := os.ReadFile(*userDataFile)
			if err != nil {
				return err
			}
			req.CloudInitUserData = string(raw)
		}

		vm, jobID, err := client.CreateVM(ctx, projectID, req, "")
		if err != nil {
			return err
		}
		if *wait && jobID != "" {
			if _, err := client.WaitJob(ctx, projectID, jobID, 2*time.Second); err != nil {
				return err
			}
			if refreshed, rErr := client.ResolveVM(ctx, projectID, vm.ID); rErr == nil {
				vm = refreshed
			}
		}
		if *asJSON {
			return a.printJSON(map[string]any{"vm": vm, "job_id": jobID})
		}
		fmt.Fprintf(a.Stdout, "VM %s (%s) state=%s job=%s\n", vm.Name, vm.ID, vm.State, jobID)
		return nil

	case "start", "stop", "delete", "rm":
		action := sub
		if action == "rm" {
			action = "delete"
		}
		fs := a.newFlagSet("lve vm " + sub)
		wait := fs.Bool("wait", false, "Wait for job completion")
		if len(rest) == 0 {
			return fmt.Errorf("usage: lve vm %s <vm-id-or-name> [--wait]", sub)
		}
		vmRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		vm, err := client.ResolveVM(ctx, projectID, vmRef)
		if err != nil {
			return err
		}
		updated, jobID, err := client.ActOnVM(ctx, projectID, vm.ID, action, "")
		if err != nil {
			return err
		}
		if *wait && jobID != "" {
			if _, err := client.WaitJob(ctx, projectID, jobID, 2*time.Second); err != nil {
				return err
			}
		}
		if opts.JSON {
			return a.printJSON(map[string]any{"vm": updated, "job_id": jobID})
		}
		fmt.Fprintf(a.Stdout, "Queued %s for VM %s (%s), job=%s\n", action, vm.Name, vm.ID, jobID)
		return nil

	case "console":
		fs := a.newFlagSet("lve vm console")
		urlOnly := fs.Bool("url-only", false, "Print only the web console URL for KVM VMs")
		localPort := fs.Int("local-port", 0, "Local TCP port for KVM VNC proxy (0 = ephemeral)")
		if len(rest) == 0 {
			return errors.New("usage: lve vm console <vm-id-or-name> [--url-only] [--local-port PORT]")
		}
		vmRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		vm, err := client.ResolveVM(ctx, projectID, vmRef)
		if err != nil {
			return err
		}
		return RunConsole(ctx, client, projectID, vm, ConsoleOptions{
			URLOnly:   *urlOnly,
			LocalPort: *localPort,
			Stdin:     a.Stdin,
			Stdout:    a.Stdout,
			Stderr:    a.Stderr,
			IsTTY:     a.IsTTY,
		})

	case "ssh":
		fs := a.newFlagSet("lve vm ssh")
		user := fs.String("user", "", "SSH username")
		identity := fs.String("identity", "", "Path to SSH private key")
		port := fs.Int("port", 22, "SSH port")
		printIP := fs.Bool("print-ip", false, "Print selected IP address and exit")
		dryRun := fs.Bool("dry-run", false, "Print ssh command without executing")
		fs.StringVar(user, "l", "", "SSH username")
		fs.StringVar(identity, "i", "", "Path to SSH private key")
		fs.IntVar(port, "p", 22, "SSH port")
		if len(rest) == 0 {
			return errors.New("usage: lve vm ssh <vm-id-or-name> [flags] [-- ssh-args...]")
		}
		vmRef := rest[0]
		var flagPart, extraSSH []string
		for i := 1; i < len(rest); i++ {
			if rest[i] == "--" {
				extraSSH = rest[i+1:]
				break
			}
			flagPart = append(flagPart, rest[i])
		}
		if err := fs.Parse(flagPart); err != nil {
			return err
		}
		vm, err := client.ResolveVM(ctx, projectID, vmRef)
		if err != nil {
			return err
		}
		nics, err := client.ListVMNICs(ctx, projectID, vm.ID)
		if err != nil {
			return err
		}
		addr, err := SelectSSHAddress(nics)
		if err != nil {
			return err
		}
		if *printIP {
			fmt.Fprintln(a.Stdout, addr)
			return nil
		}
		sshArgs := BuildSSHArgs(addr, *user, *identity, *port, extraSSH)
		if *dryRun {
			fmt.Fprintf(a.Stdout, "ssh %s\n", strings.Join(sshArgs, " "))
			return nil
		}
		return a.ExecSSH(ctx, sshArgs)

	case "clone":
		fs := a.newFlagSet("lve vm clone")
		name := fs.String("name", "", "Name for cloned VM (required)")
		offRef := fs.String("instance-type", "", "Instance type ID or name (optional)")
		netRef := fs.String("network", "", "Network ID or name (optional)")
		includeVols := fs.Bool("include-volumes", false, "Clone attached data volumes")
		quiesce := fs.Bool("quiesce", false, "Freeze guest filesystem on KVM")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve vm clone <vm-id-or-name> --name <new-name> [flags]")
		}
		vmRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		vm, err := client.ResolveVM(ctx, projectID, vmRef)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"name":            strings.TrimSpace(*name),
			"include_volumes": *includeVols,
			"quiesce":         *quiesce,
		}
		if strings.TrimSpace(*offRef) != "" {
			off, oErr := client.ResolveOffering(ctx, projectID, *offRef)
			if oErr != nil {
				return oErr
			}
			payload["offering_id"] = off.ID
		}
		if strings.TrimSpace(*netRef) != "" {
			net, nErr := client.ResolveNetwork(ctx, projectID, *netRef)
			if nErr != nil {
				return nErr
			}
			payload["network_id"] = net.ID
		}
		cloned, err := client.CloneVM(ctx, projectID, vm.ID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(cloned)
		}
		fmt.Fprintf(a.Stdout, "Cloning VM %s (%s) from %s (state=%s)\n", cloned.Name, cloned.ID, vm.Name, cloned.State)
		return nil

	case "create-template":
		fs := a.newFlagSet("lve vm create-template")
		name := fs.String("name", "", "Template name (required)")
		osType := fs.String("os", "linux", "OS type")
		minCPUs := fs.Int("min-cpus", 0, "Minimum vCPUs")
		minMemMB := fs.Int64("min-memory-mb", 0, "Minimum memory in MiB")
		global := fs.Bool("global", false, "Create a global template (requires system_admin)")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve vm create-template <vm-id-or-name> --name <tpl-name> [flags]")
		}
		vmRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		vm, err := client.ResolveVM(ctx, projectID, vmRef)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"name":    strings.TrimSpace(*name),
			"os_type": strings.TrimSpace(*osType),
			"global":  *global,
		}
		if *minCPUs > 0 {
			payload["minimum_cpus"] = *minCPUs
		}
		if *minMemMB > 0 {
			payload["minimum_memory_bytes"] = *minMemMB << 20
		}
		tpl, err := client.CreateTemplateFromVM(ctx, projectID, vm.ID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(tpl)
		}
		fmt.Fprintf(a.Stdout, "Queued template %s (%s, state=%s) from VM %s\n", tpl.Name, tpl.ID, tpl.State, vm.Name)
		return nil

	default:
		return fmt.Errorf("unknown vm subcommand %q", sub)
	}
}

func (a *App) cmdSnapshot(ctx context.Context, g GlobalFlags, args []string) error {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve snapshot <list|clone|create-template> [flags]")
		return nil
	}
	sub := args[0]
	rest := args[1:]
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}
	resolveSnap := func(ref string) (catalog.VMSnapshot, error) {
		items, err := client.ListVMSnapshots(ctx, projectID)
		if err != nil {
			return catalog.VMSnapshot{}, err
		}
		return resolveByIDOrName("VM snapshot", ref, items,
			func(s catalog.VMSnapshot) string { return s.ID },
			func(s catalog.VMSnapshot) string { return s.Name })
	}

	switch sub {
	case "list", "ls":
		items, err := client.ListVMSnapshots(ctx, projectID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(items)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tVM\tSIZE\tSTATE")
		for _, s := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", shortID(s.ID), s.Name, shortID(s.VMID), s.SizeBytes, s.State)
		}
		return tw.Flush()

	case "clone":
		fs := a.newFlagSet("lve snapshot clone")
		name := fs.String("name", "", "Name for cloned VM (required)")
		offRef := fs.String("instance-type", "", "Instance type ID or name (optional)")
		netRef := fs.String("network", "", "Network ID or name (optional)")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve snapshot clone <snapshot-id-or-name> --name <new-vm-name> [flags]")
		}
		ref := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		snap, err := resolveSnap(ref)
		if err != nil {
			return err
		}
		payload := map[string]any{"name": strings.TrimSpace(*name)}
		if strings.TrimSpace(*offRef) != "" {
			off, oErr := client.ResolveOffering(ctx, projectID, *offRef)
			if oErr != nil {
				return oErr
			}
			payload["offering_id"] = off.ID
		}
		if strings.TrimSpace(*netRef) != "" {
			net, nErr := client.ResolveNetwork(ctx, projectID, *netRef)
			if nErr != nil {
				return nErr
			}
			payload["network_id"] = net.ID
		}
		vm, err := client.CloneVMFromSnapshot(ctx, projectID, snap.ID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(vm)
		}
		fmt.Fprintf(a.Stdout, "Cloning VM %s (%s) from snapshot %s (state=%s)\n", vm.Name, vm.ID, snap.Name, vm.State)
		return nil

	case "create-template":
		fs := a.newFlagSet("lve snapshot create-template")
		name := fs.String("name", "", "Template name (required)")
		osType := fs.String("os", "linux", "OS type")
		minCPUs := fs.Int("min-cpus", 0, "Minimum vCPUs")
		minMemMB := fs.Int64("min-memory-mb", 0, "Minimum memory in MiB")
		global := fs.Bool("global", false, "Create a global template (requires system_admin)")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve snapshot create-template <snapshot-id-or-name> --name <tpl-name> [flags]")
		}
		ref := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		snap, err := resolveSnap(ref)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"name":    strings.TrimSpace(*name),
			"os_type": strings.TrimSpace(*osType),
			"global":  *global,
		}
		if *minCPUs > 0 {
			payload["minimum_cpus"] = *minCPUs
		}
		if *minMemMB > 0 {
			payload["minimum_memory_bytes"] = *minMemMB << 20
		}
		tpl, err := client.CreateTemplateFromSnapshot(ctx, projectID, snap.ID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(tpl)
		}
		fmt.Fprintf(a.Stdout, "Queued template %s (%s, state=%s) from snapshot %s\n", tpl.Name, tpl.ID, tpl.State, snap.Name)
		return nil

	default:
		return fmt.Errorf("unknown snapshot subcommand %q (expected list, clone, create-template)", sub)
	}
}

func (a *App) cmdK3s(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve k3s <list|kubeconfig|replace-node|pool|csi-manifest> ...")
		return nil
	}
	if len(args) == 0 {
		return errors.New("usage: lve k3s <list|kubeconfig|replace-node|pool|csi-manifest> ...")
	}
	sub := args[0]
	rest := args[1:]
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}

	switch sub {
	case "list", "ls":
		clusters, err := client.ListK3sClusters(ctx, projectID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(clusters)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tSTATE\tVERSION\tRUNTIME\tCP/WORKERS\tCNI")
		for _, c := range clusters {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\n",
				shortID(c.ID), c.Name, c.State, c.K3sVersion, c.Runtime,
				c.ControlPlaneCount, c.WorkerCount, c.CNI)
		}
		return tw.Flush()

	case "kubeconfig":
		fs := a.newFlagSet("lve k3s kubeconfig")
		merge := fs.Bool("merge", false, "Merge into ~/.kube/config (or --kubeconfig)")
		kubeconfigPath := fs.String("kubeconfig", "", "Target kubeconfig path for --merge")
		outputPath := fs.String("output", "", "Write kubeconfig to a file instead of stdout")
		contextName := fs.String("context-name", "", "Context name when merging (default: lve-<cluster>)")
		setCurrent := fs.Bool("set-current", true, "Set merged cluster as current-context")
		if len(rest) == 0 {
			return errors.New("usage: lve k3s kubeconfig <cluster-id-or-name> [--merge] [--output PATH]")
		}
		clusterRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		cluster, err := client.ResolveCluster(ctx, projectID, clusterRef)
		if err != nil {
			return err
		}
		incoming, err := client.GetK3sKubeconfig(ctx, projectID, cluster.ID)
		if err != nil {
			return err
		}
		if *merge {
			targetPath, err := DefaultKubeconfigPath(*kubeconfigPath)
			if err != nil {
				return err
			}
			var existing []byte
			if raw, rErr := os.ReadFile(targetPath); rErr == nil {
				existing = raw
			} else if !errors.Is(rErr, os.ErrNotExist) {
				return rErr
			}
			ctxName := strings.TrimSpace(*contextName)
			if ctxName == "" {
				ctxName = "lve-" + strings.ToLower(strings.ReplaceAll(cluster.Name, " ", "-"))
			}
			merged, err := MergeKubeconfig(existing, incoming, ctxName, *setCurrent)
			if err != nil {
				return err
			}
			if err := WriteFileAtomic(targetPath, merged); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "Merged context %q into %s\n", ctxName, targetPath)
			return nil
		}
		if *outputPath != "" {
			if err := WriteFileAtomic(*outputPath, incoming); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "Wrote kubeconfig for %q to %s\n", cluster.Name, *outputPath)
			return nil
		}
		_, err = a.Stdout.Write(incoming)
		return err

	case "replace-node":
		fs := a.newFlagSet("lve k3s replace-node")
		reason := fs.String("reason", "", "Reason for replacing the node")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) < 2 {
			return errors.New("usage: lve k3s replace-node <cluster-id-or-name> <node-id-or-name> [--reason TEXT]")
		}
		clusterRef := rest[0]
		nodeRef := rest[1]
		if err := fs.Parse(rest[2:]); err != nil {
			return err
		}
		cluster, err := client.ResolveCluster(ctx, projectID, clusterRef)
		if err != nil {
			return err
		}
		_, nodes, err := client.GetK3sCluster(ctx, projectID, cluster.ID)
		if err != nil {
			return err
		}
		node, err := resolveByIDOrName("k3s node", nodeRef, nodes,
			func(n catalog.K3sNode) string { return n.ID },
			func(n catalog.K3sNode) string { return n.NodeName })
		if err != nil {
			return err
		}
		replaced, err := client.ReplaceK3sNode(ctx, projectID, cluster.ID, node.ID, *reason)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(replaced)
		}
		fmt.Fprintf(a.Stdout, "Queued replacement for %s node %s (%s) in cluster %s\n", replaced.Role, replaced.NodeName, replaced.ID, cluster.Name)
		return nil

	case "pool", "pools":
		return a.cmdK3sPool(ctx, client, projectID, opts, rest)

	case "csi-manifest":
		fs := a.newFlagSet("lve k3s csi-manifest")
		image := fs.String("image", "", "Override CSI driver container image")
		storagePool := fs.String("storage-pool", "", "Override default storage pool UUID")
		outputPath := fs.String("output", "", "Write manifest YAML to a file instead of stdout")
		if len(rest) == 0 {
			return errors.New("usage: lve k3s csi-manifest <cluster-id-or-name> [--image IMAGE] [--storage-pool UUID] [--output PATH]")
		}
		clusterRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		cluster, err := client.ResolveCluster(ctx, projectID, clusterRef)
		if err != nil {
			return err
		}
		manifest, err := client.GetK3sCSIManifest(ctx, projectID, cluster.ID, *image, *storagePool)
		if err != nil {
			return err
		}
		if *outputPath != "" {
			if err := WriteFileAtomic(*outputPath, manifest); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "Wrote CSI manifest for %q to %s\n", cluster.Name, *outputPath)
			return nil
		}
		_, err = a.Stdout.Write(manifest)
		return err

	default:
		return fmt.Errorf("unknown k3s subcommand %q (expected list, kubeconfig, replace-node, pool, csi-manifest)", sub)
	}
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func parseTaintSpec(raw string) (catalog.K3sNodeTaint, error) {
	keyPart, effect, ok := strings.Cut(raw, ":")
	if !ok || strings.TrimSpace(keyPart) == "" || strings.TrimSpace(effect) == "" {
		return catalog.K3sNodeTaint{}, fmt.Errorf("invalid taint %q (expected key=value:Effect or key:Effect)", raw)
	}
	key, val, _ := strings.Cut(keyPart, "=")
	return catalog.K3sNodeTaint{Key: strings.TrimSpace(key), Value: strings.TrimSpace(val), Effect: strings.TrimSpace(effect)}, nil
}

func (a *App) cmdK3sPool(ctx context.Context, client *Client, projectID string, opts EffectiveOptions, args []string) error {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve k3s pool <list|create|scale|delete> <cluster> ...")
		return nil
	}
	sub := args[0]
	rest := args[1:]
	if len(rest) == 0 {
		return fmt.Errorf("usage: lve k3s pool %s <cluster-id-or-name> ...", sub)
	}
	cluster, err := client.ResolveCluster(ctx, projectID, rest[0])
	if err != nil {
		return err
	}
	rest = rest[1:]

	switch sub {
	case "list", "ls":
		pools, err := client.ListK3sNodePools(ctx, projectID, cluster.ID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(pools)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tARCH\tREADY/DESIRED\tAUTOSCALE\tSTATE")
		for _, p := range pools {
			as := "off"
			if p.AutoscaleEnabled {
				as = fmt.Sprintf("%d-%d", p.MinNodes, p.MaxNodes)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d\t%s\t%s\n",
				shortID(p.ID), p.Name, p.Architecture, p.ReadyCount, p.DesiredCount, as, p.State)
		}
		return tw.Flush()

	case "create":
		fs := a.newFlagSet("lve k3s pool create")
		offRef := fs.String("instance-type", "", "Instance type ID or name (required)")
		count := fs.Int("count", 1, "Initial desired node count")
		arch := fs.String("arch", "", "Architecture (amd64 or arm64)")
		tplRef := fs.String("template", "", "Template ID or name override")
		poolStorage := fs.String("storage-pool", "", "Storage pool UUID override")
		autoscale := fs.Bool("autoscale", false, "Enable autoscaling for this pool")
		minNodes := fs.Int("min", 0, "Minimum nodes when autoscaling")
		maxNodes := fs.Int("max", 5, "Maximum nodes when autoscaling")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		var labelFlags, taintFlags stringSliceFlag
		fs.Var(&labelFlags, "label", "Node label key=value (repeatable)")
		fs.Var(&taintFlags, "taint", "Node taint key=value:Effect (repeatable)")
		if len(rest) == 0 {
			return errors.New("usage: lve k3s pool create <cluster> <name> --instance-type <type> [flags]")
		}
		poolName := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		maxSet := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max" {
				maxSet = true
			}
		})
		if strings.TrimSpace(*offRef) == "" {
			return errors.New("--instance-type is required")
		}
		off, err := client.ResolveOffering(ctx, projectID, *offRef)
		if err != nil {
			return err
		}
		req := K3sNodePoolCreateRequest{
			Name:             poolName,
			OfferingID:       off.ID,
			Architecture:     strings.TrimSpace(*arch),
			StoragePoolID:    strings.TrimSpace(*poolStorage),
			DesiredCount:     *count,
			AutoscaleEnabled: *autoscale,
			MinNodes:         minNodes,
		}
		if maxSet {
			req.MaxNodes = maxNodes
		}
		if *tplRef != "" {
			tpl, err := client.ResolveTemplate(ctx, projectID, *tplRef)
			if err != nil {
				return err
			}
			req.TemplateID = tpl.ID
		}
		if len(labelFlags) > 0 {
			req.Labels = make(map[string]string, len(labelFlags))
			for _, raw := range labelFlags {
				k, v, ok := strings.Cut(raw, "=")
				if !ok || strings.TrimSpace(k) == "" {
					return fmt.Errorf("invalid label %q (expected key=value)", raw)
				}
				req.Labels[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		for _, raw := range taintFlags {
			t, err := parseTaintSpec(raw)
			if err != nil {
				return err
			}
			req.Taints = append(req.Taints, t)
		}
		created, err := client.CreateK3sNodePool(ctx, projectID, cluster.ID, req)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(created)
		}
		fmt.Fprintf(a.Stdout, "Created node pool %s (%s) in cluster %s (desired=%d)\n", created.Name, created.ID, cluster.Name, created.DesiredCount)
		return nil

	case "scale":
		fs := a.newFlagSet("lve k3s pool scale")
		count := fs.Int("count", -1, "New desired node count")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve k3s pool scale <cluster> <pool-id-or-name> --count N")
		}
		poolRef := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if *count < 0 {
			return errors.New("--count must be >= 0")
		}
		pools, err := client.ListK3sNodePools(ctx, projectID, cluster.ID)
		if err != nil {
			return err
		}
		pool, err := resolveByIDOrName("k3s node pool", poolRef, pools,
			func(p catalog.K3sNodePool) string { return p.ID },
			func(p catalog.K3sNodePool) string { return p.Name })
		if err != nil {
			return err
		}
		updated, err := client.UpdateK3sNodePool(ctx, projectID, cluster.ID, pool.ID, map[string]any{"desired_count": *count})
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(updated)
		}
		fmt.Fprintf(a.Stdout, "Updated node pool %s desired_count=%d\n", updated.Name, updated.DesiredCount)
		return nil

	case "delete", "rm":
		if len(rest) != 1 {
			return errors.New("usage: lve k3s pool delete <cluster> <pool-id-or-name>")
		}
		pools, err := client.ListK3sNodePools(ctx, projectID, cluster.ID)
		if err != nil {
			return err
		}
		pool, err := resolveByIDOrName("k3s node pool", rest[0], pools,
			func(p catalog.K3sNodePool) string { return p.ID },
			func(p catalog.K3sNodePool) string { return p.Name })
		if err != nil {
			return err
		}
		deleted, err := client.DeleteK3sNodePool(ctx, projectID, cluster.ID, pool.ID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(deleted)
		}
		fmt.Fprintf(a.Stdout, "Queued deletion for node pool %s (%s)\n", deleted.Name, deleted.ID)
		return nil

	default:
		return fmt.Errorf("unknown k3s pool subcommand %q (expected list, create, scale, delete)", sub)
	}
}

func (a *App) cmdTemplate(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve template <list|upload> ...")
		return nil
	}
	if len(args) == 0 {
		return errors.New("usage: lve template <list|upload> ...")
	}
	sub := args[0]
	rest := args[1:]
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}

	switch sub {
	case "list", "ls":
		projectID, err := client.ResolveProjectID(ctx, opts.Project)
		if err != nil {
			return err
		}
		items, err := client.ListTemplates(ctx, projectID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(items)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tOS\tFORMAT\tARCH\tSTATE\tSIZE")
		for _, t := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				shortID(t.ID), t.Name, t.OSType, t.Format, t.Architecture, t.State, formatBytes(t.RawSizeBytes))
		}
		return tw.Flush()

	case "upload":
		fs := a.newFlagSet("lve template upload")
		name := fs.String("name", "", "Template name (required)")
		imageRef := fs.String("image-ref", "", "Image reference (defaults to base filename)")
		osType := fs.String("os", "linux", "OS type (linux, windows, freebsd, other)")
		format := fs.String("format", "raw", "Template format (raw, firecracker_ext4)")
		arch := fs.String("arch", "amd64", "Architecture (amd64, arm64)")
		firmware := fs.String("firmware", "bios", "Default firmware (bios, uefi, uefi_secure)")
		tpm := fs.Bool("tpm", false, "Default vTPM enabled")
		minCPUs := fs.Int("min-cpus", 1, "Minimum vCPUs")
		minMemMiB := fs.Int64("min-memory-mb", 512, "Minimum memory in MiB")
		global := fs.Bool("global", false, "Create as global template (requires system_admin)")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve template upload <file> --name <name> [flags]")
		}
		filePath := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		projectID := ""
		if !*global {
			projectID, err = client.ResolveProjectID(ctx, opts.Project)
			if err != nil {
				return err
			}
		}
		f, err := os.Open(filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() <= 0 {
			return fmt.Errorf("%s must be a non-empty regular file", filePath)
		}
		imgRef := strings.TrimSpace(*imageRef)
		if imgRef == "" {
			imgRef = filepath.Base(filePath)
		}
		tpl, err := client.CreateTemplate(ctx, projectID, *global, TemplateCreateRequest{
			Name:               strings.TrimSpace(*name),
			ImageRef:           imgRef,
			OSType:             strings.TrimSpace(*osType),
			Format:             strings.TrimSpace(*format),
			Architecture:       strings.TrimSpace(*arch),
			Firmware:           strings.TrimSpace(*firmware),
			TPMEnabled:         *tpm,
			MinimumCPUs:        *minCPUs,
			MinimumMemoryBytes: *minMemMiB << 20,
		})
		if err != nil {
			return fmt.Errorf("create template record: %w", err)
		}
		fmt.Fprintf(a.Stderr, "Uploading %s (%s) to template %s...\n", filePath, formatBytes(info.Size()), tpl.ID)
		res, err := client.UploadTemplate(ctx, projectID, tpl.ID, *global, f, info.Size())
		if err != nil {
			return fmt.Errorf("upload template bytes: %w", err)
		}
		if *asJSON {
			return a.printJSON(res)
		}
		fmt.Fprintf(a.Stdout, "Template %s (%s) state=%s size=%s sha256=%s\n",
			tpl.Name, res.TemplateID, res.State, formatBytes(res.RawSizeBytes), res.RawSHA256)
		return nil

	default:
		return fmt.Errorf("unknown template subcommand %q (expected list, upload)", sub)
	}
}

func (a *App) cmdDNS(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve dns <list|add|delete> <vpc> ...")
		return nil
	}
	if len(args) == 0 {
		return errors.New("usage: lve dns <list|add|delete> <vpc> ...")
	}
	sub := args[0]
	rest := args[1:]
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}

	switch sub {
	case "list", "ls":
		if len(rest) != 1 {
			return errors.New("usage: lve dns list <vpc-id-or-name>")
		}
		vpc, err := client.ResolveVPC(ctx, projectID, rest[0])
		if err != nil {
			return err
		}
		custom, auto, err := client.ListVPCDNS(ctx, projectID, vpc.ID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(map[string]any{"records": custom, "auto_records": auto})
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "KIND\tHOSTNAME\tIPS\tSOURCE/ID")
		for _, r := range custom {
			fmt.Fprintf(tw, "custom\t%s\t%s\t%s\n", r.Hostname, strings.Join(r.IPAddresses, ","), shortID(r.ID))
		}
		for _, r := range auto {
			status := r.SourceType + ":" + r.SourceName
			if r.Overridden {
				status += " (overridden)"
			}
			fmt.Fprintf(tw, "auto\t%s\t%s\t%s\n", r.Hostname, strings.Join(r.IPAddresses, ","), status)
		}
		return tw.Flush()

	case "add":
		if len(rest) < 3 {
			return errors.New("usage: lve dns add <vpc-id-or-name> <hostname> <ip...>")
		}
		vpc, err := client.ResolveVPC(ctx, projectID, rest[0])
		if err != nil {
			return err
		}
		rec, err := client.CreateVPCDNS(ctx, projectID, vpc.ID, rest[1], rest[2:])
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(rec)
		}
		fmt.Fprintf(a.Stdout, "Added DNS record %s -> %s (%s)\n", rec.Hostname, strings.Join(rec.IPAddresses, ","), rec.ID)
		return nil

	case "delete", "rm":
		if len(rest) != 2 {
			return errors.New("usage: lve dns delete <vpc-id-or-name> <record-id-or-hostname>")
		}
		vpc, err := client.ResolveVPC(ctx, projectID, rest[0])
		if err != nil {
			return err
		}
		custom, _, err := client.ListVPCDNS(ctx, projectID, vpc.ID)
		if err != nil {
			return err
		}
		rec, err := resolveByIDOrName("DNS record", rest[1], custom,
			func(r catalog.VPCDNSRecord) string { return r.ID },
			func(r catalog.VPCDNSRecord) string { return r.Hostname })
		if err != nil {
			return err
		}
		if err := client.DeleteVPCDNS(ctx, projectID, vpc.ID, rec.ID); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Deleted DNS record %s (%s)\n", rec.Hostname, rec.ID)
		return nil

	default:
		return fmt.Errorf("unknown dns subcommand %q (expected list, add, delete)", sub)
	}
}

func (a *App) cmdPCI(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(a.Stderr, "usage: lve pci [list] [--host UUID] [--type TYPE] [--available]")
		return nil
	}
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if sub != "list" && sub != "ls" {
		return fmt.Errorf("unknown pci subcommand %q (expected list)", sub)
	}
	fs := a.newFlagSet("lve pci list")
	hostID := fs.String("host", "", "Filter by host UUID")
	devType := fs.String("type", "", "Filter by device type (gpu, audio, nic, storage, usb, accelerator, other)")
	available := fs.Bool("available", false, "Show only unattached devices")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}
	devices, err := client.ListProjectPCIDevices(ctx, projectID, *hostID, *devType, *available)
	if err != nil {
		return err
	}
	if opts.JSON {
		return a.printJSON(devices)
	}
	tw := a.newTabWriter()
	fmt.Fprintln(tw, "ID\tHOST\tADDRESS\tTYPE\tIOMMU\tMODEL\tSTATUS")
	for _, d := range devices {
		status := "available"
		if d.InUse {
			status = "in_use"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			shortID(d.ID), d.HostName, d.PCIAddress, d.DeviceType, d.IOMMUGroup, d.DeviceName, status)
	}
	return tw.Flush()
}

func (a *App) cmdBackup(ctx context.Context, g GlobalFlags, args []string) error {
	if hasHelpFlag(args) || len(args) == 0 {
		fmt.Fprintln(a.Stderr, "usage: lve backup <list|create|restore|delete|target|policy> [flags]")
		return nil
	}
	sub := args[0]
	rest := args[1:]
	if sub == "list" || sub == "ls" || sub == "create" || sub == "restore" || sub == "delete" || sub == "rm" || sub == "policy" || sub == "policies" {
		return a.cmdBackupResource(ctx, g, sub, rest)
	}
	if sub != "target" && sub != "targets" {
		return fmt.Errorf("unknown backup subcommand %q (expected list, create, restore, delete, target, or policy)", sub)
	}
	if len(rest) == 0 || hasHelpFlag(rest) {
		fmt.Fprintln(a.Stderr, "usage: lve backup target <list|create|test|delete> [flags]")
		return nil
	}
	sub = rest[0]
	rest = rest[1:]

	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}

	resolveTarget := func(ref string) (catalog.BackupTarget, error) {
		items, err := client.ListBackupTargets(ctx)
		if err != nil {
			return catalog.BackupTarget{}, err
		}
		return resolveByIDOrName("backup target", ref, items,
			func(t catalog.BackupTarget) string { return t.ID },
			func(t catalog.BackupTarget) string { return t.Name })
	}

	switch sub {
	case "list", "ls":
		items, err := client.ListBackupTargets(ctx)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(items)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tKIND\tDEFAULT\tLOCATION\tSTATUS\tLAST TEST")
		for _, t := range items {
			loc := t.S3Endpoint + "/" + t.S3Bucket
			if t.Kind == "s3" && t.S3Prefix != "" {
				loc += "/" + t.S3Prefix
			}
			if t.Kind == "nfs" {
				loc = t.NFSServer + ":" + t.NFSExportPath
			}
			def := "no"
			if t.IsDefault {
				def = "yes"
			}
			st := "enabled"
			if !t.Enabled {
				st = "disabled"
			}
			lastTest := "untested"
			if t.LastTestOK != nil {
				if *t.LastTestOK {
					lastTest = "ok"
				} else {
					lastTest = "failed"
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				shortID(t.ID), t.Name, t.Kind, def, loc, st, lastTest)
		}
		return tw.Flush()

	case "create":
		fs := a.newFlagSet("lve backup target create")
		kind := fs.String("kind", "", "Target kind: s3 or nfs (required)")
		desc := fs.String("description", "", "Optional description")
		isDefault := fs.Bool("default", false, "Set as default backup target")
		endpoint := fs.String("s3-endpoint", "", "S3 endpoint URL")
		region := fs.String("region", "us-east-1", "S3 region")
		bucket := fs.String("bucket", "", "S3 bucket name")
		prefix := fs.String("prefix", "", "Optional S3 key prefix")
		accessKey := fs.String("access-key", "", "S3 access key ID")
		secretKey := fs.String("secret-key", "", "S3 secret access key (env: LVE_BACKUP_S3_SECRET_KEY)")
		pathStyle := fs.Bool("path-style", true, "Use S3 path-style addressing")
		insecure := fs.Bool("insecure", false, "Skip TLS verification for S3 endpoint")
		server := fs.String("server", "", "NFS server hostname or IP")
		exportPath := fs.String("export", "", "NFS export path")
		mountOpts := fs.String("mount-options", "", "Optional NFS mount options")
		localPath := fs.String("local-path", "", "Optional mounted local NFS directory")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve backup target create <name> --kind <s3|nfs> [flags]")
		}
		name := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		secret := strings.TrimSpace(*secretKey)
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("LVE_BACKUP_S3_SECRET_KEY"))
		}
		req := BackupTargetCreateRequest{
			Name:                 name,
			Description:          *desc,
			Kind:                 strings.ToLower(strings.TrimSpace(*kind)),
			IsDefault:            *isDefault,
			S3Endpoint:           *endpoint,
			S3Region:             *region,
			S3Bucket:             *bucket,
			S3Prefix:             *prefix,
			S3AccessKeyID:        *accessKey,
			S3SecretAccessKey:    secret,
			S3ForcePathStyle:     pathStyle,
			S3InsecureSkipVerify: *insecure,
			NFSServer:            *server,
			NFSExportPath:        *exportPath,
			NFSMountOptions:      *mountOpts,
			NFSLocalPath:         *localPath,
		}
		created, err := client.CreateBackupTarget(ctx, req)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(created)
		}
		fmt.Fprintf(a.Stdout, "Created backup target %s (%s, %s)\n", created.Name, created.ID, created.Kind)
		return nil

	case "test":
		if len(rest) != 1 {
			return errors.New("usage: lve backup target test <id-or-name>")
		}
		target, err := resolveTarget(rest[0])
		if err != nil {
			return err
		}
		res, err := client.TestBackupTarget(ctx, target.ID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(res)
		}
		status := "FAILED"
		if res.OK {
			status = "OK"
		}
		fmt.Fprintf(a.Stdout, "%s (%dms): %s\n", status, res.LatencyMs, res.Message)
		if !res.OK {
			return errors.New("backup target connectivity test failed")
		}
		return nil

	case "delete", "rm":
		if len(rest) != 1 {
			return errors.New("usage: lve backup target delete <id-or-name>")
		}
		target, err := resolveTarget(rest[0])
		if err != nil {
			return err
		}
		if err := client.DeleteBackupTarget(ctx, target.ID); err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(map[string]any{"deleted": true, "id": target.ID, "name": target.Name})
		}
		fmt.Fprintf(a.Stdout, "Deleted backup target %s (%s)\n", target.Name, target.ID)
		return nil

	default:
		return fmt.Errorf("unknown backup target subcommand %q (expected list, create, test, delete)", sub)
	}
}

func (a *App) cmdBackupResource(ctx context.Context, g GlobalFlags, sub string, rest []string) error {
	_, opts, client, err := a.loadClient(g)
	if err != nil {
		return err
	}
	projectID, err := client.ResolveProjectID(ctx, opts.Project)
	if err != nil {
		return err
	}
	resolveTargetID := func(ref string) (string, error) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return "", nil
		}
		items, err := client.ListBackupTargets(ctx)
		if err != nil {
			return "", err
		}
		t, err := resolveByIDOrName("backup target", ref, items,
			func(t catalog.BackupTarget) string { return t.ID },
			func(t catalog.BackupTarget) string { return t.Name })
		if err != nil {
			return "", err
		}
		return t.ID, nil
	}
	resolveBackup := func(ref string) (catalog.Backup, error) {
		items, err := client.ListBackups(ctx, projectID)
		if err != nil {
			return catalog.Backup{}, err
		}
		return resolveByIDOrName("backup", ref, items,
			func(b catalog.Backup) string { return b.ID },
			func(b catalog.Backup) string { return b.Name })
	}

	switch sub {
	case "list", "ls":
		items, err := client.ListBackups(ctx, projectID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(items)
		}
		tw := a.newTabWriter()
		fmt.Fprintln(tw, "ID\tNAME\tSOURCE\tSIZE\tSTATE")
		for _, b := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%d\t%s\n", shortID(b.ID), b.Name, b.SourceType, b.SourceName, b.SizeBytes, b.State)
		}
		return tw.Flush()

	case "create":
		fs := a.newFlagSet("lve backup create")
		sourceType := fs.String("source-type", "", "Source type: vm, volume, or k3s_cluster")
		sourceID := fs.String("source", "", "Source ID")
		targetRef := fs.String("target", "", "Backup target ID or name (optional, uses default)")
		name := fs.String("name", "", "Optional backup name")
		quiesce := fs.Bool("quiesce", false, "Freeze guest filesystem on KVM")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*sourceType) == "" || strings.TrimSpace(*sourceID) == "" {
			return errors.New("usage: lve backup create --source-type <vm|volume|k3s_cluster> --source <id> [flags]")
		}
		targetID, err := resolveTargetID(*targetRef)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"source_type": strings.TrimSpace(*sourceType),
			"source_id":   strings.TrimSpace(*sourceID),
			"quiesce":     *quiesce,
		}
		if targetID != "" {
			payload["backup_target_id"] = targetID
		}
		if *name != "" {
			payload["name"] = *name
		}
		created, err := client.CreateBackup(ctx, projectID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(created)
		}
		fmt.Fprintf(a.Stdout, "Created backup %s (%s, state=%s)\n", created.Name, created.ID, created.State)
		return nil

	case "restore":
		fs := a.newFlagSet("lve backup restore")
		name := fs.String("name", "", "Name for restored VM or volume (required)")
		zoneID := fs.String("zone", "", "Target zone UUID (cross-zone restore)")
		hostID := fs.String("host", "", "Target host UUID (cross-host restore)")
		poolID := fs.String("storage-pool", "", "Target storage pool UUID")
		netID := fs.String("network", "", "Target network UUID (for VM restore)")
		offID := fs.String("instance-type", "", "Instance type UUID override (for VM restore)")
		asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
		if len(rest) == 0 {
			return errors.New("usage: lve backup restore <id-or-name> --name <new-name> [flags]")
		}
		ref := rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		bk, err := resolveBackup(ref)
		if err != nil {
			return err
		}
		payload := map[string]any{"name": strings.TrimSpace(*name)}
		if *zoneID != "" {
			payload["zone_id"] = *zoneID
		}
		if *hostID != "" {
			payload["host_id"] = *hostID
		}
		if *poolID != "" {
			payload["storage_pool_id"] = *poolID
		}
		if *netID != "" {
			payload["network_id"] = *netID
		}
		if *offID != "" {
			payload["offering_id"] = *offID
		}
		res, err := client.RestoreBackup(ctx, projectID, bk.ID, payload)
		if err != nil {
			return err
		}
		if *asJSON {
			return a.printJSON(res)
		}
		fmt.Fprintf(a.Stdout, "Queued restore from backup %s (job=%s)\n", bk.Name, res.JobID)
		return nil

	case "delete", "rm":
		if len(rest) != 1 {
			return errors.New("usage: lve backup delete <id-or-name>")
		}
		bk, err := resolveBackup(rest[0])
		if err != nil {
			return err
		}
		del, err := client.DeleteBackup(ctx, projectID, bk.ID)
		if err != nil {
			return err
		}
		if opts.JSON {
			return a.printJSON(del)
		}
		fmt.Fprintf(a.Stdout, "Backup %s state=%s\n", del.Name, del.State)
		return nil

	case "policy", "policies":
		if len(rest) == 0 || hasHelpFlag(rest) {
			fmt.Fprintln(a.Stderr, "usage: lve backup policy <list|create|run|delete> [flags]")
			return nil
		}
		psub := rest[0]
		prest := rest[1:]
		resolvePol := func(ref string) (catalog.BackupPolicy, error) {
			items, err := client.ListBackupPolicies(ctx, projectID)
			if err != nil {
				return catalog.BackupPolicy{}, err
			}
			return resolveByIDOrName("backup policy", ref, items,
				func(p catalog.BackupPolicy) string { return p.ID },
				func(p catalog.BackupPolicy) string { return p.Name })
		}
		switch psub {
		case "list", "ls":
			items, err := client.ListBackupPolicies(ctx, projectID)
			if err != nil {
				return err
			}
			if opts.JSON {
				return a.printJSON(items)
			}
			tw := a.newTabWriter()
			fmt.Fprintln(tw, "ID\tNAME\tSOURCE\tINTERVAL\tRETENTION\tENABLED")
			for _, p := range items {
				fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%dm\t%d / %dd\t%t\n",
					shortID(p.ID), p.Name, p.SourceType, shortID(p.SourceID), p.IntervalMinutes, p.RetentionCount, p.RetentionDays, p.Enabled)
			}
			return tw.Flush()
		case "create":
			fs := a.newFlagSet("lve backup policy create")
			sourceType := fs.String("source-type", "", "Source type: vm, volume, or k3s_cluster")
			sourceID := fs.String("source", "", "Source ID")
			targetRef := fs.String("target", "", "Backup target ID or name (optional)")
			interval := fs.Int("interval", 1440, "Interval in minutes (15-43200)")
			retainCount := fs.Int("retain-count", 7, "Retention count (1-100)")
			retainDays := fs.Int("retain-days", 30, "Retention days (0-3650)")
			quiesce := fs.Bool("quiesce", false, "Freeze guest filesystem on KVM")
			asJSON := fs.Bool("json", opts.JSON, "Emit JSON output")
			if len(prest) == 0 {
				return errors.New("usage: lve backup policy create <name> --source-type <type> --source <id> [flags]")
			}
			name := prest[0]
			if err := fs.Parse(prest[1:]); err != nil {
				return err
			}
			targetID, err := resolveTargetID(*targetRef)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"name":             name,
				"source_type":      *sourceType,
				"source_id":        *sourceID,
				"interval_minutes": *interval,
				"retention_count":  *retainCount,
				"retention_days":   *retainDays,
				"quiesce":          *quiesce,
			}
			if targetID != "" {
				payload["backup_target_id"] = targetID
			}
			created, err := client.CreateBackupPolicy(ctx, projectID, payload)
			if err != nil {
				return err
			}
			if *asJSON {
				return a.printJSON(created)
			}
			fmt.Fprintf(a.Stdout, "Created backup policy %s (%s)\n", created.Name, created.ID)
			return nil
		case "run":
			if len(prest) != 1 {
				return errors.New("usage: lve backup policy run <id-or-name>")
			}
			pol, err := resolvePol(prest[0])
			if err != nil {
				return err
			}
			bk, err := client.RunBackupPolicyNow(ctx, projectID, pol.ID)
			if err != nil {
				return err
			}
			if opts.JSON {
				return a.printJSON(bk)
			}
			fmt.Fprintf(a.Stdout, "Triggered backup %s (%s, state=%s)\n", bk.Name, bk.ID, bk.State)
			return nil
		case "delete", "rm":
			if len(prest) != 1 {
				return errors.New("usage: lve backup policy delete <id-or-name>")
			}
			pol, err := resolvePol(prest[0])
			if err != nil {
				return err
			}
			if err := client.DeleteBackupPolicy(ctx, projectID, pol.ID); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "Deleted backup policy %s (%s)\n", pol.Name, pol.ID)
			return nil
		default:
			return fmt.Errorf("unknown backup policy subcommand %q (expected list, create, run, delete)", psub)
		}
	default:
		return fmt.Errorf("unknown backup subcommand %q", sub)
	}
}
