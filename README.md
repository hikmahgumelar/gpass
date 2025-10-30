# gpass is an cli app to manage password 

#Feature
## - Can copy to clipboard 
## - File gpassdb will automate created after add fist server, the location of file gpassdb at /home/$USER/.gpassdb

```
gpass (server-based) usage:
  gpass add          # interactively add server (prompts: server, username, password)
  gpass get <server> # show username for server
  gpass copy <server># copy server password to clipboard (requires master key)
  gpass remove <server>
  gpass list

Env:
  GPASS_KEY  master key for encryption (if not set you'll be prompted)
  GPASS_DB   optional path to db file (defaults to ~/.gpassdb)

Notes:
  - One record per server. Adding same server will overwrite.
  - Clipboard is cleared after 30s.
```

# How To build 

## 1. go build -o gpass main.go 
## 2. mv gpass /usr/local/bin/
## 3. File of 
=======
# Gpass

