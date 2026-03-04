# mcp-fs-go

Go-based Filesystem MCP server + local config UI for Codex.

## Build

```powershell
cd C:\Users\Administrator\mcp-fs-go
go build -o .\bin\mcp-fs-go.exe .\cmd\mcp-fs-go
```

## Run (stdio MCP server)

```powershell
.\bin\mcp-fs-go.exe --config .\config.json
```

## Run config UI

```powershell
.\bin\mcp-fs-go.exe --config .\config.json --ui --ui-addr 127.0.0.1:8787
```

## Notes

- Configure allowed roots and permissions in `config.json`.
- The server enforces root sandboxing and max read/write sizes.

