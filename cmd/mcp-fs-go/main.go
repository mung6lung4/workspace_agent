package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type ShellConfig struct {
	Enabled bool `json:"enabled"`

	AllowedExecutables      []string `json:"allowed_executables"`
	AllowedCommandPrefixes  []string `json:"allowed_command_prefixes"`
	EnvAllowlist            []string `json:"env_allowlist"`
	TimeoutMs               int      `json:"timeout_ms"`
	MaxStdoutBytes          int64    `json:"max_stdout_bytes"`
	MaxStderrBytes          int64    `json:"max_stderr_bytes"`
	CwdPolicy               string   `json:"cwd_policy"` // "root_only" or "under_allowed_roots"
}

type SearchConfig struct {
	Enabled      bool     `json:"enabled"`
	RgExecutable string   `json:"rg_executable"` // optional override, else PATH
	DefaultArgs  []string `json:"default_args"`  // e.g. ["--hidden"]
	ExcludeGlobs []string `json:"exclude_globs"` // e.g. [".git/**", "node_modules/**"]
	TimeoutMs    int      `json:"timeout_ms"`
	MaxMatches   int      `json:"max_matches"`
}

type GitConfig struct {
	Enabled        bool     `json:"enabled"`
	GitExecutable  string   `json:"git_executable"` // optional override, else PATH
	AllowCommands  []string `json:"allow_commands"`  // subset like ["status","diff","log","show","blame"]
	TimeoutMs      int      `json:"timeout_ms"`
	MaxOutputBytes int64    `json:"max_output_bytes"`
}

type Config struct {
	AllowedRoots []string `json:"allowed_roots"`
	ReadOnly     bool     `json:"read_only"`

	MaxReadBytes  int64 `json:"max_read_bytes"`
	MaxWriteBytes int64 `json:"max_write_bytes"`

	AllowDelete bool `json:"allow_delete"`
	AllowRename bool `json:"allow_rename"`
	AllowMkdir  bool `json:"allow_mkdir"`
	AllowGlob   bool `json:"allow_glob"`
	AllowList   bool `json:"allow_list"`

	Shell  ShellConfig  `json:"shell"`
	Search SearchConfig `json:"search"`
	Git    GitConfig    `json:"git"`
}

func defaultConfig() Config {
	home, _ := os.UserHomeDir()
	return Config{
		AllowedRoots:  []string{home},
		ReadOnly:      false,
		MaxReadBytes:  2 << 20,
		MaxWriteBytes: 2 << 20,
		AllowDelete:   false,
		AllowRename:   false,
		AllowMkdir:    true,
		AllowGlob:     true,
		AllowList:     true,
		Shell: ShellConfig{
			Enabled:                 true,
			AllowedExecutables:      []string{"rg.exe", "git.exe", "go.exe", "python.exe", "bun.exe"},
			AllowedCommandPrefixes:  []string{"rg --json", "git status", "git diff", "git log", "git show", "git blame", "go test", "go fmt", "python -m", "bun test", "bun run"},
			EnvAllowlist:            []string{"PATH", "HOME", "USERPROFILE", "TEMP", "TMP"},
			TimeoutMs:               30000,
			MaxStdoutBytes:          2 << 20,
			MaxStderrBytes:          1 << 20,
			CwdPolicy:               "under_allowed_roots",
		},
		Search: SearchConfig{
			Enabled:      true,
			RgExecutable: "",
			DefaultArgs:  []string{"--hidden", "--no-follow"},
			ExcludeGlobs: []string{".git/**", "node_modules/**"},
			TimeoutMs:    30000,
			MaxMatches:   2000,
		},
		Git: GitConfig{
			Enabled:        true,
			GitExecutable:  "",
			AllowCommands:  []string{"status", "diff", "log", "show", "blame"},
			TimeoutMs:      30000,
			MaxOutputBytes: 2 << 20,
		},
	}
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.AllowedRoots) == 0 {
		return cfg, fmt.Errorf("allowed_roots is empty")
	}
	if cfg.MaxReadBytes <= 0 {
		cfg.MaxReadBytes = 2 << 20
	}
	if cfg.MaxWriteBytes <= 0 {
		cfg.MaxWriteBytes = 2 << 20
	}
	if cfg.Shell.TimeoutMs <= 0 {
		cfg.Shell.TimeoutMs = 30000
	}
	if cfg.Shell.MaxStdoutBytes <= 0 {
		cfg.Shell.MaxStdoutBytes = 2 << 20
	}
	if cfg.Shell.MaxStderrBytes <= 0 {
		cfg.Shell.MaxStderrBytes = 1 << 20
	}
	if cfg.Shell.CwdPolicy == "" {
		cfg.Shell.CwdPolicy = "under_allowed_roots"
	}
	if cfg.Search.TimeoutMs <= 0 {
		cfg.Search.TimeoutMs = 30000
	}
	if cfg.Search.MaxMatches <= 0 {
		cfg.Search.MaxMatches = 2000
	}
	if cfg.Git.TimeoutMs <= 0 {
		cfg.Git.TimeoutMs = 30000
	}
	if cfg.Git.MaxOutputBytes <= 0 {
		cfg.Git.MaxOutputBytes = 2 << 20
	}
	return cfg, nil
}

func saveConfig(path string, cfg Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func normAbs(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return abs, nil
}

func isUnderRoot(path string, root string) bool {
	if root == "" {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	rel = filepath.Clean(rel)
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func enforceAllowed(path string, roots []string) (string, error) {
	p, err := normAbs(path)
	if err != nil {
		return "", err
	}
	for _, r := range roots {
		nr, err := normAbs(r)
		if err != nil {
			continue
		}
		if isUnderRoot(p, nr) {
			return p, nil
		}
	}
	return "", fmt.Errorf("path is outside allowed roots")
}

func enforceCwdPolicy(cwd string, cfg Config) (string, error) {
	ap, err := enforceAllowed(cwd, cfg.AllowedRoots)
	if err != nil {
		return "", err
	}
	switch cfg.Shell.CwdPolicy {
	case "root_only":
		for _, r := range cfg.AllowedRoots {
			nr, err := normAbs(r)
			if err != nil {
				continue
			}
			if ap == nr {
				return ap, nil
			}
		}
		return "", fmt.Errorf("cwd must equal an allowed root")
	case "under_allowed_roots", "":
		return ap, nil
	default:
		return "", fmt.Errorf("unknown cwd_policy")
	}
}

func normalizeExeName(exe string) string {
	exe = strings.TrimSpace(exe)
	exe = filepath.Base(exe)
	if runtime.GOOS == "windows" {
		exe = strings.ToLower(exe)
		if filepath.Ext(exe) == "" {
			exe += ".exe"
		}
	}
	return exe
}

func isAllowedExecutable(cfg Config, exe string) bool {
	want := normalizeExeName(exe)
	for _, a := range cfg.Shell.AllowedExecutables {
		if normalizeExeName(a) == want {
			return true
		}
	}
	return false
}

func normalizePrefix(exe string, args []string) string {
	parts := []string{normalizeExeName(exe)}
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

func normalizePrefixString(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return ""
	}
	parts := strings.Fields(prefix)
	if len(parts) == 0 {
		return ""
	}
	parts[0] = normalizeExeName(parts[0])
	return strings.Join(parts, " ")
}

func isAllowedPrefix(cfg Config, exe string, args []string) bool {
	if len(cfg.Shell.AllowedCommandPrefixes) == 0 {
		return true
	}
	full := normalizePrefix(exe, args)
	full = strings.ToLower(full)
	for _, p := range cfg.Shell.AllowedCommandPrefixes {
		p = strings.ToLower(normalizePrefixString(p))
		if p == "" {
			continue
		}
		if strings.HasPrefix(full, p) {
			return true
		}
	}
	return false
}

type limitedBuffer struct {
	Limit int64
	Buf   []byte
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remain := b.Limit - int64(len(b.Buf))
	if remain <= 0 {
		return len(p), nil
	}
	if int64(len(p)) > remain {
		b.Buf = append(b.Buf, p[:remain]...)
		return len(p), nil
	}
	b.Buf = append(b.Buf, p...)
	return len(p), nil
}

func filteredEnv(allow []string) []string {
	if len(allow) == 0 {
		return []string{}
	}
	want := map[string]bool{}
	for _, k := range allow {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		want[k] = true
	}
	var out []string
	for _, kv := range os.Environ() {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := parts[0]
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		if want[key] {
			out = append(out, kv)
		}
	}
	return out
}

func execWithLimits(ctx context.Context, exe string, args []string, cwd string, envAllowlist []string, maxStdout, maxStderr int64) (int, string, string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = cwd
	cmd.Env = filteredEnv(envAllowlist)

	var stdout limitedBuffer
	stdout.Limit = maxStdout
	var stderr limitedBuffer
	stderr.Limit = maxStderr
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
			return exitCode, string(stdout.Buf), string(stderr.Buf), nil
		}
		return -1, string(stdout.Buf), string(stderr.Buf), err
	}
	return exitCode, string(stdout.Buf), string(stderr.Buf), nil
}

type jsonrpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonrpcErr struct {
	Code    int   `json:"code"`
	Message string `json:"message"`
	Data    any   `json:"data,omitempty"`
}

type jsonrpcResp struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      any         `json:"id"`
	Result  any         `json:"result,omitempty"`
	Error   *jsonrpcErr `json:"error,omitempty"`
}

func respond(w io.Writer, id any, result any, err *jsonrpcErr) {
	resp := jsonrpcResp{JSONRPC: "2.0", ID: id, Result: result, Error: err}
	b, _ := json.Marshal(resp)
	b = append(b, '\n')
	w.Write(b)
}

func toolList() any {
	return map[string]any{
		"tools": []any{
			map[string]any{
				"name":        "fs.read_file",
				"description": "Read a file (text) with optional byte range and sha256.",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":       map[string]any{"type": "string"},
						"offset":     map[string]any{"type": "integer", "minimum": 0},
						"length":     map[string]any{"type": "integer", "minimum": 1},
						"max_bytes":  map[string]any{"type": "integer", "minimum": 1},
						"want_sha256": map[string]any{"type": "boolean", "default": false},
					},
					"required": []string{"path"},
				},
			},
			map[string]any{
				"name":        "fs.write_file",
				"description": "Write a text file (atomic by default).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":         map[string]any{"type": "string"},
						"content":      map[string]any{"type": "string"},
						"mode":         map[string]any{"type": "string", "enum": []string{"overwrite", "append"}},
						"atomic":       map[string]any{"type": "boolean", "default": true},
						"create_dirs":  map[string]any{"type": "boolean", "default": true},
					},
					"required": []string{"path", "content"},
				},
			},
			map[string]any{
				"name":        "fs.list_dir",
				"description": "List directory entries (non-recursive).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{"type": "string"},
					},
					"required": []string{"path"},
				},
			},
			map[string]any{
				"name":        "fs.glob",
				"description": "Glob files under an allowed root. Supports filepath.Glob patterns.",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"pattern": map[string]any{"type": "string"},
						"root":    map[string]any{"type": "string", "description": "Optional base root for pattern."},
					},
					"required": []string{"pattern"},
				},
			},
			map[string]any{
				"name":        "fs.stat",
				"description": "Stat a path (file or dir).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{"type": "string"},
					},
					"required": []string{"path"},
				},
			},
			map[string]any{
				"name":        "fs.delete",
				"description": "Delete a file.",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{"type": "string"},
					},
					"required": []string{"path"},
				},
			},
			map[string]any{
				"name":        "fs.rename",
				"description": "Rename/move a path.",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"from": map[string]any{"type": "string"},
						"to":   map[string]any{"type": "string"},
					},
					"required": []string{"from", "to"},
				},
			},
			map[string]any{
				"name":        "fs.mkdir",
				"description": "Create a directory (mkdir -p).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{"type": "string"},
					},
					"required": []string{"path"},
				},
			},
			map[string]any{
				"name":        "shell.run",
				"description": "Run an allowed executable with args inside allowed roots (whitelist + prefix enforced).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"exe": map[string]any{"type": "string"},
						"args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"cwd": map[string]any{"type": "string"},
					},
					"required": []string{"exe", "args", "cwd"},
				},
			},
			map[string]any{
				"name":        "search.rg",
				"description": "Search text with ripgrep (rg --json).",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"root": map[string]any{"type": "string"},
						"pattern": map[string]any{"type": "string"},
						"glob": map[string]any{"type": "string"},
						"ignore_case": map[string]any{"type": "boolean", "default": false},
						"max_matches": map[string]any{"type": "integer", "minimum": 1},
						"context": map[string]any{"type": "integer", "minimum": 0, "maximum": 5, "default": 0},
					},
					"required": []string{"root", "pattern"},
				},
			},
			map[string]any{
				"name":        "git.status",
				"description": "git status --porcelain=v1",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
					},
					"required": []string{"repo"},
				},
			},
			map[string]any{
				"name":        "git.diff",
				"description": "git diff (optionally --staged)",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
						"staged": map[string]any{"type": "boolean", "default": false},
					},
					"required": []string{"repo"},
				},
			},
			map[string]any{
				"name":        "git.log",
				"description": "git log --oneline -n N",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
						"n": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
					},
					"required": []string{"repo"},
				},
			},
			map[string]any{
				"name":        "git.show",
				"description": "git show <rev>",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
						"rev": map[string]any{"type": "string", "default": "HEAD"},
					},
					"required": []string{"repo"},
				},
			},
			map[string]any{
				"name":        "git.blame",
				"description": "git blame -- <path>",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
						"path": map[string]any{"type": "string"},
					},
					"required": []string{"repo", "path"},
				},
			},
		},
	}
}

func resourcesList(cfgPath string) any {
	return map[string]any{
		"resources": []any{
			map[string]any{
				"uri":         "config://fs",
				"name":        "Filesystem MCP config",
				"description": "Active configuration for mcp-fs-go",
				"mimeType":    "application/json",
				"_path":       cfgPath,
			},
		},
	}
}

func resourcesRead(cfgPath string, uri string) (any, *jsonrpcErr) {
	if uri != "config://fs" {
		return nil, &jsonrpcErr{Code: -32602, Message: "unknown resource uri"}
	}
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, &jsonrpcErr{Code: -32000, Message: "failed to read config", Data: err.Error()}
	}
	return map[string]any{
		"contents": []any{
			map[string]any{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     string(b),
			},
		},
	}, nil
}

func callTool(cfg Config, name string, args map[string]any) (any, *jsonrpcErr) {
	switch name {
	case "fs.read_file":
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		var offset int64 = 0
		if v, ok := args["offset"].(float64); ok {
			offset = int64(v)
		}
		var length int64 = 0
		if v, ok := args["length"].(float64); ok {
			length = int64(v)
		}
		maxBytes := cfg.MaxReadBytes
		if v, ok := args["max_bytes"].(float64); ok && int64(v) > 0 {
			if int64(v) < maxBytes {
				maxBytes = int64(v)
			}
		}
		wantHash := false
		if v, ok := args["want_sha256"].(bool); ok {
			wantHash = v
		}

		f, err := os.Open(ap)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "open failed", Data: err.Error()}
		}
		defer f.Close()
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return nil, &jsonrpcErr{Code: -32000, Message: "seek failed", Data: err.Error()}
			}
		}
		var r io.Reader = io.LimitReader(f, maxBytes)
		if length > 0 && length < maxBytes {
			r = io.LimitReader(f, length)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "read failed", Data: err.Error()}
		}
		out := map[string]any{
			"path":       ap,
			"offset":     offset,
			"bytes_read": len(data),
			"text":       string(data),
		}
		if wantHash {
			h := sha256.Sum256(data)
			out["sha256"] = hex.EncodeToString(h[:])
		}
		return out, nil

	case "fs.write_file":
		if cfg.ReadOnly {
			return nil, &jsonrpcErr{Code: -32001, Message: "read_only is enabled"}
		}
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		content, ok := args["content"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "content must be string"}
		}
		if int64(len(content)) > cfg.MaxWriteBytes {
			return nil, &jsonrpcErr{Code: -32002, Message: "content too large", Data: cfg.MaxWriteBytes}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		mode := "overwrite"
		if v, ok := args["mode"].(string); ok && v != "" {
			mode = v
		}
		atomic := true
		if v, ok := args["atomic"].(bool); ok {
			atomic = v
		}
		createDirs := true
		if v, ok := args["create_dirs"].(bool); ok {
			createDirs = v
		}
		if createDirs {
			if err := os.MkdirAll(filepath.Dir(ap), 0o755); err != nil {
				return nil, &jsonrpcErr{Code: -32000, Message: "mkdir failed", Data: err.Error()}
			}
		}

		if mode == "append" {
			f, err := os.OpenFile(ap, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return nil, &jsonrpcErr{Code: -32000, Message: "open for append failed", Data: err.Error()}
			}
			defer f.Close()
			if _, err := f.WriteString(content); err != nil {
				return nil, &jsonrpcErr{Code: -32000, Message: "append failed", Data: err.Error()}
			}
			return map[string]any{"path": ap, "bytes_written": len(content), "mode": "append"}, nil
		}

		if !atomic {
			if err := os.WriteFile(ap, []byte(content), 0o644); err != nil {
				return nil, &jsonrpcErr{Code: -32000, Message: "write failed", Data: err.Error()}
			}
			return map[string]any{"path": ap, "bytes_written": len(content), "mode": "overwrite", "atomic": false}, nil
		}

		tmp := ap + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "write tmp failed", Data: err.Error()}
		}
		if err := os.Rename(tmp, ap); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "rename tmp failed", Data: err.Error()}
		}
		return map[string]any{"path": ap, "bytes_written": len(content), "mode": "overwrite", "atomic": true}, nil

	case "fs.list_dir":
		if !cfg.AllowList {
			return nil, &jsonrpcErr{Code: -32001, Message: "list_dir disabled"}
		}
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		entries, err := os.ReadDir(ap)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "readdir failed", Data: err.Error()}
		}
		out := make([]any, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			out = append(out, map[string]any{
				"name":  e.Name(),
				"isDir": e.IsDir(),
				"size":  func() int64 { if info != nil { return info.Size() }; return -1 }(),
			})
		}
		return map[string]any{"path": ap, "entries": out}, nil

	case "fs.glob":
		if !cfg.AllowGlob {
			return nil, &jsonrpcErr{Code: -32001, Message: "glob disabled"}
		}
		pat, ok := args["pattern"].(string)
		if !ok || pat == "" {
			return nil, &jsonrpcErr{Code: -32602, Message: "pattern must be string"}
		}
		root := ""
		if v, ok := args["root"].(string); ok && v != "" {
			root = v
		}
		base := ""
		if root != "" {
			ap, err := enforceAllowed(root, cfg.AllowedRoots)
			if err != nil {
				return nil, &jsonrpcErr{Code: -32001, Message: "root not allowed", Data: err.Error()}
			}
			base = ap
		} else {
			ap, err := enforceAllowed(".", cfg.AllowedRoots)
			if err == nil {
				base = ap
			}
		}
		full := pat
		if base != "" && !filepath.IsAbs(pat) {
			full = filepath.Join(base, pat)
		}
		matches, err := filepath.Glob(full)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "glob failed", Data: err.Error()}
		}
		filtered := make([]string, 0, len(matches))
		for _, m := range matches {
			if ap, err := enforceAllowed(m, cfg.AllowedRoots); err == nil {
				filtered = append(filtered, ap)
			}
		}
		return map[string]any{"pattern": pat, "matches": filtered}, nil

	case "fs.stat":
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		info, err := os.Stat(ap)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "stat failed", Data: err.Error()}
		}
		return map[string]any{
			"path":    ap,
			"is_dir":  info.IsDir(),
			"size":    info.Size(),
			"mtime":   info.ModTime().UTC().Format(time.RFC3339Nano),
			"mode":    info.Mode().String(),
		}, nil

	case "fs.delete":
		if cfg.ReadOnly || !cfg.AllowDelete {
			return nil, &jsonrpcErr{Code: -32001, Message: "delete disabled"}
		}
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		if err := os.Remove(ap); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "remove failed", Data: err.Error()}
		}
		return map[string]any{"path": ap, "deleted": true}, nil

	case "fs.rename":
		if cfg.ReadOnly || !cfg.AllowRename {
			return nil, &jsonrpcErr{Code: -32001, Message: "rename disabled"}
		}
		from, ok := args["from"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "from must be string"}
		}
		to, ok := args["to"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "to must be string"}
		}
		af, err := enforceAllowed(from, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "from not allowed", Data: err.Error()}
		}
		at, err := enforceAllowed(to, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "to not allowed", Data: err.Error()}
		}
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "mkdir for rename failed", Data: err.Error()}
		}
		if err := os.Rename(af, at); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "rename failed", Data: err.Error()}
		}
		return map[string]any{"from": af, "to": at, "renamed": true}, nil

	case "fs.mkdir":
		if cfg.ReadOnly || !cfg.AllowMkdir {
			return nil, &jsonrpcErr{Code: -32001, Message: "mkdir disabled"}
		}
		p, ok := args["path"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
		}
		ap, err := enforceAllowed(p, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
		}
		if err := os.MkdirAll(ap, 0o755); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "mkdir failed", Data: err.Error()}
		}
		return map[string]any{"path": ap, "created": true}, nil

	case "shell.run":
		if !cfg.Shell.Enabled {
			return nil, &jsonrpcErr{Code: -32001, Message: "shell disabled"}
		}
		exe, ok := args["exe"].(string)
		if !ok || strings.TrimSpace(exe) == "" {
			return nil, &jsonrpcErr{Code: -32602, Message: "exe must be string"}
		}
		cwd, ok := args["cwd"].(string)
		if !ok || strings.TrimSpace(cwd) == "" {
			return nil, &jsonrpcErr{Code: -32602, Message: "cwd must be string"}
		}
		var argv []string
		if raw, ok := args["args"].([]any); ok {
			for _, v := range raw {
				s, ok := v.(string)
				if !ok {
					return nil, &jsonrpcErr{Code: -32602, Message: "args must be array of strings"}
				}
				argv = append(argv, s)
			}
		} else {
			return nil, &jsonrpcErr{Code: -32602, Message: "args must be array"}
		}
		if !isAllowedExecutable(cfg, exe) {
			return nil, &jsonrpcErr{Code: -32001, Message: "executable not allowed", Data: exe}
		}
		if !isAllowedPrefix(cfg, exe, argv) {
			return nil, &jsonrpcErr{Code: -32001, Message: "command prefix not allowed", Data: normalizePrefix(exe, argv)}
		}
		acwd, err := enforceCwdPolicy(cwd, cfg)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "cwd not allowed", Data: err.Error()}
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Shell.TimeoutMs)*time.Millisecond)
		defer cancel()
		exit, out, errOut, err := execWithLimits(ctx, exe, argv, acwd, cfg.Shell.EnvAllowlist, cfg.Shell.MaxStdoutBytes, cfg.Shell.MaxStderrBytes)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "exec failed", Data: err.Error()}
		}
		return map[string]any{
			"exe":       exe,
			"args":      argv,
			"cwd":       acwd,
			"exit_code": exit,
			"stdout":    out,
			"stderr":    errOut,
		}, nil

	case "search.rg":
		if !cfg.Search.Enabled {
			return nil, &jsonrpcErr{Code: -32001, Message: "search disabled"}
		}
		root, ok := args["root"].(string)
		if !ok || strings.TrimSpace(root) == "" {
			return nil, &jsonrpcErr{Code: -32602, Message: "root must be string"}
		}
		pattern, ok := args["pattern"].(string)
		if !ok {
			return nil, &jsonrpcErr{Code: -32602, Message: "pattern must be string"}
		}
		aroot, err := enforceAllowed(root, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "root not allowed", Data: err.Error()}
		}
		ignoreCase := false
		if v, ok := args["ignore_case"].(bool); ok {
			ignoreCase = v
		}
		maxMatches := cfg.Search.MaxMatches
		if v, ok := args["max_matches"].(float64); ok && int(v) > 0 {
			if int(v) < maxMatches {
				maxMatches = int(v)
			}
		}
		contextLines := 0
		if v, ok := args["context"].(float64); ok && int(v) >= 0 {
			contextLines = int(v)
		}
		glob := ""
		if v, ok := args["glob"].(string); ok {
			glob = v
		}

		rgExe := cfg.Search.RgExecutable
		if strings.TrimSpace(rgExe) == "" {
			rgExe = "rg"
		}

		var rgArgs []string
		rgArgs = append(rgArgs, "--json")
		rgArgs = append(rgArgs, cfg.Search.DefaultArgs...)
		for _, eg := range cfg.Search.ExcludeGlobs {
			eg = strings.TrimSpace(eg)
			if eg == "" {
				continue
			}
			rgArgs = append(rgArgs, "--glob", "!"+eg)
		}
		if ignoreCase {
			rgArgs = append(rgArgs, "-i")
		}
		if contextLines > 0 {
			rgArgs = append(rgArgs, "--context", strconv.Itoa(contextLines))
		}
		if glob != "" {
			rgArgs = append(rgArgs, "--glob", glob)
		}
		rgArgs = append(rgArgs, pattern)
		rgArgs = append(rgArgs, aroot)

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Search.TimeoutMs)*time.Millisecond)
		defer cancel()

		// We run rg via exec; parse --json output line by line.
		cmd := exec.CommandContext(ctx, rgExe, rgArgs...)
		cmd.Dir = aroot
		cmd.Env = filteredEnv(cfg.Shell.EnvAllowlist)
		stdout, _ := cmd.StdoutPipe()
		stderr, _ := cmd.StderrPipe()
		if err := cmd.Start(); err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "rg start failed", Data: err.Error()}
		}

		type rgEvent struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		type matchData struct {
			Path struct {
				Text string `json:"text"`
			} `json:"path"`
			Lines struct {
				Text string `json:"text"`
			} `json:"lines"`
			LineNumber int `json:"line_number"`
		}

		dec := json.NewDecoder(stdout)
		var matches []any
		for {
			var ev rgEvent
			if err := dec.Decode(&ev); err != nil {
				break
			}
			if ev.Type != "match" {
				continue
			}
			var md matchData
			if err := json.Unmarshal(ev.Data, &md); err != nil {
				continue
			}
			matches = append(matches, map[string]any{
				"path": md.Path.Text,
				"line": md.LineNumber,
				"text": strings.TrimRight(md.Lines.Text, "\n"),
			})
			if len(matches) >= maxMatches {
				break
			}
		}
		_ = stdout.Close()
		errOutBytes, _ := io.ReadAll(io.LimitReader(stderr, 1<<20))
		_ = stderr.Close()
		_ = cmd.Wait()

		return map[string]any{
			"root":    aroot,
			"pattern": pattern,
			"count":   len(matches),
			"matches": matches,
			"stderr":  string(errOutBytes),
		}, nil

	case "git.status", "git.diff", "git.log", "git.show", "git.blame":
		if !cfg.Git.Enabled {
			return nil, &jsonrpcErr{Code: -32001, Message: "git disabled"}
		}
		repo, ok := args["repo"].(string)
		if !ok || strings.TrimSpace(repo) == "" {
			return nil, &jsonrpcErr{Code: -32602, Message: "repo must be string"}
		}
		arepo, err := enforceAllowed(repo, cfg.AllowedRoots)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "repo not allowed", Data: err.Error()}
		}
		if _, err := os.Stat(filepath.Join(arepo, ".git")); err != nil {
			return nil, &jsonrpcErr{Code: -32001, Message: "not a git repo (.git missing)", Data: arepo}
		}
		sub := strings.TrimPrefix(name, "git.")
		allowed := false
		for _, c := range cfg.Git.AllowCommands {
			if c == sub {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, &jsonrpcErr{Code: -32001, Message: "git command disabled", Data: sub}
		}
		gitExe := cfg.Git.GitExecutable
		if strings.TrimSpace(gitExe) == "" {
			gitExe = "git"
		}
		var gitArgs []string
		gitArgs = append(gitArgs, "-C", arepo)
		switch sub {
		case "status":
			gitArgs = append(gitArgs, "status", "--porcelain=v1")
		case "diff":
			staged := false
			if v, ok := args["staged"].(bool); ok {
				staged = v
			}
			gitArgs = append(gitArgs, "diff")
			if staged {
				gitArgs = append(gitArgs, "--staged")
			}
		case "log":
			n := 50
			if v, ok := args["n"].(float64); ok && int(v) > 0 {
				n = int(v)
			}
			gitArgs = append(gitArgs, "log", "--oneline", "-n", strconv.Itoa(n))
		case "show":
			rev := "HEAD"
			if v, ok := args["rev"].(string); ok && strings.TrimSpace(v) != "" {
				rev = v
			}
			gitArgs = append(gitArgs, "show", rev)
		case "blame":
			p, ok := args["path"].(string)
			if !ok || strings.TrimSpace(p) == "" {
				return nil, &jsonrpcErr{Code: -32602, Message: "path must be string"}
			}
			ap, err := enforceAllowed(filepath.Join(arepo, p), cfg.AllowedRoots)
			if err != nil {
				return nil, &jsonrpcErr{Code: -32001, Message: "path not allowed", Data: err.Error()}
			}
			rel, _ := filepath.Rel(arepo, ap)
			gitArgs = append(gitArgs, "blame", "--", rel)
		default:
			return nil, &jsonrpcErr{Code: -32601, Message: "unknown git tool"}
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Git.TimeoutMs)*time.Millisecond)
		defer cancel()
		exit, out, errOut, err := execWithLimits(ctx, gitExe, gitArgs, arepo, cfg.Shell.EnvAllowlist, cfg.Git.MaxOutputBytes, cfg.Git.MaxOutputBytes)
		if err != nil {
			return nil, &jsonrpcErr{Code: -32000, Message: "git exec failed", Data: err.Error()}
		}
		return map[string]any{
			"repo":      arepo,
			"command":   sub,
			"exit_code": exit,
			"stdout":    out,
			"stderr":    errOut,
		}, nil
	}
	return nil, &jsonrpcErr{Code: -32601, Message: "unknown tool"}
}

type toolCallParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]any         `json:"arguments"`
}

type resReadParams struct {
	URI string `json:"uri"`
}

func parseParams[T any](raw json.RawMessage, out *T) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func runStdioServer(cfgPath string, cfg Config) error {
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	for {
		var req jsonrpcReq
		if err := dec.Decode(&req); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		switch req.Method {
		case "initialize":
			resp := jsonrpcResp{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"protocolVersion": "2024-11-05",
					"capabilities": map[string]any{
						"tools":     map[string]any{},
						"resources": map[string]any{},
					},
					"serverInfo": map[string]any{"name": "mcp-fs-go", "version": "0.1.0"},
				},
			}
			enc.Encode(resp)

		case "ping":
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})

		case "tools/list":
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Result: toolList()})

		case "tools/call":
			var p toolCallParams
			if err := parseParams(req.Params, &p); err != nil {
				enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonrpcErr{Code: -32602, Message: "invalid params", Data: err.Error()}})
				continue
			}
			if p.Arguments == nil {
				p.Arguments = map[string]any{}
			}
			res, jerr := callTool(cfg, p.Name, p.Arguments)
			if jerr != nil {
				enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Error: jerr})
				continue
			}
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"content": []any{map[string]any{"type": "json", "json": res}}}})

		case "resources/list":
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Result: resourcesList(cfgPath)})

		case "resources/read":
			var p resReadParams
			if err := parseParams(req.Params, &p); err != nil {
				enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonrpcErr{Code: -32602, Message: "invalid params", Data: err.Error()}})
				continue
			}
			r, jerr := resourcesRead(cfgPath, p.URI)
			if jerr != nil {
				enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Error: jerr})
				continue
			}
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Result: r})

		default:
			enc.Encode(jsonrpcResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonrpcErr{Code: -32601, Message: "method not found"}})
		}
	}
}

func runUI(cfgPath string) error {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/html; charset=utf-8")
		fmt.Fprint(w, uiHTML)
	})

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			cfg, err := loadConfig(cfgPath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("content-type", "application/json")
			json.NewEncoder(w).Encode(cfg)
		case http.MethodPost:
			var cfg Config
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}
			if len(cfg.AllowedRoots) == 0 {
				http.Error(w, "allowed_roots is empty", http.StatusBadRequest)
				return
			}
			if err := saveConfig(cfgPath, cfg); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("content-type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"saved": true})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/selftest", func(w http.ResponseWriter, r *http.Request) {
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		type check struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
			Msg  string `json:"msg,omitempty"`
		}
		var checks []check
		for _, root := range cfg.AllowedRoots {
			_, err := normAbs(root)
			checks = append(checks, check{Name: "root:" + root, OK: err == nil, Msg: func() string { if err != nil { return err.Error() }; return "" }()})
		}
		w.Header().Set("content-type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"checks": checks})
	})

	srv := &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", uiAddrFlag)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Config UI: http://%s/\n", ln.Addr().String())
	return srv.Serve(ln)
}

var (
	cfgPathFlag string
	uiFlag      bool
	uiAddrFlag  string
)

const uiHTML = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcp-fs-go Config</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial; margin: 24px; max-width: 1100px; }
    textarea { width: 100%; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
    .row { display:flex; gap: 12px; align-items:center; flex-wrap: wrap; margin: 12px 0; }
    button { padding: 10px 14px; }
    .ok { color: #0a7; }
    .err { color: #c00; white-space: pre-wrap; }
    code { background: #f4f4f4; padding: 2px 6px; border-radius: 4px; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 14px; }
    .card h2 { margin: 0 0 10px 0; font-size: 16px; }
    label { display:block; font-weight: 600; margin: 10px 0 6px; }
    input[type="text"], input[type="number"] { width: 100%; padding: 8px; }
    .small { font-size: 12px; color: #555; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .split { display:grid; grid-template-columns: 1fr; gap: 10px; }
    details summary { cursor: pointer; }
  </style>
</head>
<body>
  <h1>mcp-fs-go</h1>
  <p>Configure Filesystem + Search + Git + Shell tools used by Codex. After saving, restart Codex to reload the MCP server.</p>
  <div class="row">
    <button id="reload">Reload</button>
    <button id="save">Save</button>
    <button id="selftest">Self-test</button>
    <span id="status"></span>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Roots & FS</h2>
      <label>Allowed roots (one per line)</label>
      <textarea id="allowed_roots" rows="6" class="mono"></textarea>
      <div class="row">
        <label><input type="checkbox" id="read_only" /> Read-only</label>
      </div>
      <div class="grid">
        <div>
          <label>Max read bytes</label>
          <input type="number" id="max_read_bytes" min="1" />
        </div>
        <div>
          <label>Max write bytes</label>
          <input type="number" id="max_write_bytes" min="1" />
        </div>
      </div>
      <div class="row small">
        <label><input type="checkbox" id="allow_list" /> list_dir</label>
        <label><input type="checkbox" id="allow_glob" /> glob</label>
        <label><input type="checkbox" id="allow_mkdir" /> mkdir</label>
        <label><input type="checkbox" id="allow_rename" /> rename</label>
        <label><input type="checkbox" id="allow_delete" /> delete</label>
      </div>
    </div>

    <div class="card">
      <h2>Shell</h2>
      <div class="row">
        <label><input type="checkbox" id="shell_enabled" /> Enable shell.run</label>
      </div>
      <label>Allowed executables (one per line)</label>
      <textarea id="shell_exes" rows="6" class="mono"></textarea>
      <label>Allowed command prefixes (one per line)</label>
      <div class="small">Prefix is compared against <span class="mono">exe + args</span> (case-insensitive). Example: <span class="mono">git status</span> or <span class="mono">rg --json</span>.</div>
      <textarea id="shell_prefixes" rows="8" class="mono"></textarea>
      <div class="grid">
        <div>
          <label>Timeout (ms)</label>
          <input type="number" id="shell_timeout_ms" min="1" />
        </div>
        <div>
          <label>CWD policy</label>
          <input type="text" id="shell_cwd_policy" placeholder="under_allowed_roots or root_only" />
        </div>
      </div>
      <div class="grid">
        <div>
          <label>Max stdout bytes</label>
          <input type="number" id="shell_max_stdout" min="1" />
        </div>
        <div>
          <label>Max stderr bytes</label>
          <input type="number" id="shell_max_stderr" min="1" />
        </div>
      </div>
      <label>Env allowlist (one per line)</label>
      <textarea id="shell_env" rows="4" class="mono"></textarea>
    </div>

    <div class="card">
      <h2>Search (rg)</h2>
      <div class="row">
        <label><input type="checkbox" id="search_enabled" /> Enable search.rg</label>
      </div>
      <label>rg executable (optional)</label>
      <input type="text" id="rg_exe" class="mono" placeholder="rg" />
      <label>Default rg args (one per line)</label>
      <textarea id="rg_args" rows="4" class="mono"></textarea>
      <label>Exclude globs (one per line)</label>
      <textarea id="rg_excludes" rows="4" class="mono"></textarea>
      <div class="grid">
        <div>
          <label>Timeout (ms)</label>
          <input type="number" id="search_timeout_ms" min="1" />
        </div>
        <div>
          <label>Max matches</label>
          <input type="number" id="search_max_matches" min="1" />
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Git</h2>
      <div class="row">
        <label><input type="checkbox" id="git_enabled" /> Enable git.* tools</label>
      </div>
      <label>git executable (optional)</label>
      <input type="text" id="git_exe" class="mono" placeholder="git" />
      <label>Allowed git commands (one per line)</label>
      <textarea id="git_cmds" rows="4" class="mono"></textarea>
      <div class="grid">
        <div>
          <label>Timeout (ms)</label>
          <input type="number" id="git_timeout_ms" min="1" />
        </div>
        <div>
          <label>Max output bytes</label>
          <input type="number" id="git_max_output" min="1" />
        </div>
      </div>
    </div>
  </div>

  <details style="margin-top:16px;">
    <summary>Advanced: raw JSON</summary>
    <textarea id="raw" rows="18" class="mono"></textarea>
  </details>

  <div id="out" style="margin-top:12px;"></div>

<script>
const status = document.getElementById('status');
const out = document.getElementById('out');
function setStatus(msg, cls) { status.className = cls || ''; status.textContent = msg; }
function linesToArr(txt) {
  return txt.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
}
function arrToLines(arr) {
  return (arr || []).join('\\n');
}
function getVal(id) { return document.getElementById(id).value; }
function setVal(id, v) { document.getElementById(id).value = v ?? ''; }
function getNum(id) { return Number(document.getElementById(id).value || 0); }
function setNum(id, v) { document.getElementById(id).value = String(v ?? 0); }
function getChk(id) { return !!document.getElementById(id).checked; }
function setChk(id, v) { document.getElementById(id).checked = !!v; }

function cfgToForm(cfg) {
  setVal('allowed_roots', arrToLines(cfg.allowed_roots));
  setChk('read_only', cfg.read_only);
  setNum('max_read_bytes', cfg.max_read_bytes);
  setNum('max_write_bytes', cfg.max_write_bytes);
  setChk('allow_list', cfg.allow_list);
  setChk('allow_glob', cfg.allow_glob);
  setChk('allow_mkdir', cfg.allow_mkdir);
  setChk('allow_rename', cfg.allow_rename);
  setChk('allow_delete', cfg.allow_delete);

  cfg.shell ||= {};
  setChk('shell_enabled', cfg.shell.enabled);
  setVal('shell_exes', arrToLines(cfg.shell.allowed_executables));
  setVal('shell_prefixes', arrToLines(cfg.shell.allowed_command_prefixes));
  setVal('shell_env', arrToLines(cfg.shell.env_allowlist));
  setNum('shell_timeout_ms', cfg.shell.timeout_ms);
  setNum('shell_max_stdout', cfg.shell.max_stdout_bytes);
  setNum('shell_max_stderr', cfg.shell.max_stderr_bytes);
  setVal('shell_cwd_policy', cfg.shell.cwd_policy || 'under_allowed_roots');

  cfg.search ||= {};
  setChk('search_enabled', cfg.search.enabled);
  setVal('rg_exe', cfg.search.rg_executable || '');
  setVal('rg_args', arrToLines(cfg.search.default_args));
  setVal('rg_excludes', arrToLines(cfg.search.exclude_globs));
  setNum('search_timeout_ms', cfg.search.timeout_ms);
  setNum('search_max_matches', cfg.search.max_matches);

  cfg.git ||= {};
  setChk('git_enabled', cfg.git.enabled);
  setVal('git_exe', cfg.git.git_executable || '');
  setVal('git_cmds', arrToLines(cfg.git.allow_commands));
  setNum('git_timeout_ms', cfg.git.timeout_ms);
  setNum('git_max_output', cfg.git.max_output_bytes);

  setVal('raw', JSON.stringify(cfg, null, 2));
}

function formToCfg() {
  const cfg = {};
  cfg.allowed_roots = linesToArr(getVal('allowed_roots'));
  cfg.read_only = getChk('read_only');
  cfg.max_read_bytes = getNum('max_read_bytes');
  cfg.max_write_bytes = getNum('max_write_bytes');
  cfg.allow_list = getChk('allow_list');
  cfg.allow_glob = getChk('allow_glob');
  cfg.allow_mkdir = getChk('allow_mkdir');
  cfg.allow_rename = getChk('allow_rename');
  cfg.allow_delete = getChk('allow_delete');

  cfg.shell = {
    enabled: getChk('shell_enabled'),
    allowed_executables: linesToArr(getVal('shell_exes')),
    allowed_command_prefixes: linesToArr(getVal('shell_prefixes')),
    env_allowlist: linesToArr(getVal('shell_env')),
    timeout_ms: getNum('shell_timeout_ms'),
    max_stdout_bytes: getNum('shell_max_stdout'),
    max_stderr_bytes: getNum('shell_max_stderr'),
    cwd_policy: getVal('shell_cwd_policy') || 'under_allowed_roots',
  };

  cfg.search = {
    enabled: getChk('search_enabled'),
    rg_executable: getVal('rg_exe'),
    default_args: linesToArr(getVal('rg_args')),
    exclude_globs: linesToArr(getVal('rg_excludes')),
    timeout_ms: getNum('search_timeout_ms'),
    max_matches: getNum('search_max_matches'),
  };

  cfg.git = {
    enabled: getChk('git_enabled'),
    git_executable: getVal('git_exe'),
    allow_commands: linesToArr(getVal('git_cmds')),
    timeout_ms: getNum('git_timeout_ms'),
    max_output_bytes: getNum('git_max_output'),
  };

  setVal('raw', JSON.stringify(cfg, null, 2));
  return cfg;
}

async function loadCfg() {
  setStatus('Loading...', '');
  out.textContent = '';
  const res = await fetch('/api/config');
  const j = await res.json();
  cfgToForm(j);
  setStatus('Loaded', 'ok');
}
async function saveCfg() {
  setStatus('Saving...', '');
  out.textContent = '';
  let cfg;
  try {
    cfg = formToCfg();
  } catch (e) {
    setStatus('Invalid form values', 'err');
    return;
  }
  const res = await fetch('/api/config', { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(cfg) });
  const txt = await res.text();
  if (!res.ok) { setStatus('Save failed', 'err'); out.textContent = txt; out.className='err'; return; }
  setStatus('Saved', 'ok');
}
async function selftest() {
  setStatus('Testing...', '');
  const res = await fetch('/api/selftest');
  const j = await res.json();
  out.className = '';
  out.textContent = JSON.stringify(j, null, 2);
  setStatus('Done', 'ok');
}
document.getElementById('reload').onclick = loadCfg;
document.getElementById('save').onclick = saveCfg;
document.getElementById('selftest').onclick = selftest;
loadCfg();
</script>
</body>
</html>`

func ensureConfigFile(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	cfg := defaultConfig()
	return saveConfig(path, cfg)
}

func main() {
	flag.StringVar(&cfgPathFlag, "config", filepath.Join(".", "config.json"), "Path to config.json")
	flag.BoolVar(&uiFlag, "ui", false, "Run config UI HTTP server (in addition to stdio MCP server if stdin is a pipe)")
	flag.StringVar(&uiAddrFlag, "ui-addr", "127.0.0.1:8787", "UI listen address")
	flag.Parse()

	if err := ensureConfigFile(cfgPathFlag); err != nil {
		fmt.Fprintln(os.Stderr, "config init failed:", err)
		os.Exit(2)
	}
	cfg, err := loadConfig(cfgPathFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config load failed:", err)
		os.Exit(2)
	}

	if uiFlag {
		go func() {
			if err := runUI(cfgPathFlag); err != nil && !strings.Contains(err.Error(), "Server closed") {
				fmt.Fprintln(os.Stderr, "ui error:", err)
			}
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = ctx

	if err := runStdioServer(cfgPathFlag, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}
