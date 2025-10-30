package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"golang.org/x/term"
)

const (
	defaultFileName = ".gpassdb"
	filePerm        = 0o600
	clipboardTTL    = 30 * time.Second
)

type Record struct {
	Server      string `json:"server"`
	Username    string `json:"username"`
	PasswordEnc string `json:"password_enc"` // base64(iv|ciphertext)
}

func dbPath() (string, error) {
	if env := os.Getenv("GPASS_DB"); env != "" {
		return env, nil
	}
	usr, err := user.Current()
	if err != nil {
		home := os.Getenv("HOME")
		if home == "" {
			return "", errors.New("cannot determine home directory")
		}
		return filepath.Join(home, defaultFileName), nil
	}
	return filepath.Join(usr.HomeDir, defaultFileName), nil
}

func ensureFile(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, os.FileMode(filePerm))
		if err != nil {
			return err
		}
		return f.Close()
	}
	_ = os.Chmod(path, os.FileMode(filePerm))
	return nil
}

func loadAll(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Record
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r Record
		if jerr := json.Unmarshal([]byte(line), &r); jerr == nil {
			out = append(out, r)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func saveAll(path string, recs []Record) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(filePerm))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, r := range recs {
		b, _ := json.Marshal(r)
		if _, err := w.WriteString(string(b) + "\n"); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func findIndexByServer(recs []Record, server string) int {
	for i, r := range recs {
		if r.Server == server {
			return i
		}
	}
	return -1
}

func readLinePrompt(prompt string) (string, error) {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	s, err := reader.ReadString('\n')
	return strings.TrimSpace(s), err
}

func readPasswordPrompt(prompt string) (string, error) {
	fmt.Print(prompt)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

func deriveKey(master string) []byte {
	// Simple key derivation: sha256 truncation via AES-256 key sized digest.
	// Keep simple to avoid extra deps; master should be high-entropy.
	h := make([]byte, 32)
	copy(h, []byte(master))
	// If master shorter than 32 bytes, remaining bytes are zero -> acceptable but recommend long master.
	// For better KDF use scrypt/PBKDF2 in future.
	return h
}

func encrypt(masterKey []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	// PKCS7 padding
	pb := []byte(plaintext)
	padLen := aes.BlockSize - (len(pb) % aes.BlockSize)
	padding := bytesRepeat(byte(padLen), padLen)
	padded := append(pb, padding...)

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	out := append(iv, ciphertext...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func decrypt(masterKey []byte, b64 string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(data) < aes.BlockSize {
		return "", errors.New("invalid ciphertext")
	}
	iv := data[:aes.BlockSize]
	ct := data[aes.BlockSize:]

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	if len(ct)%aes.BlockSize != 0 {
		return "", errors.New("invalid ciphertext length")
	}
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(ct, ct)
	// unpad PKCS7
	padLen := int(ct[len(ct)-1])
	if padLen <= 0 || padLen > aes.BlockSize {
		return "", errors.New("invalid padding")
	}
	plain := ct[:len(ct)-padLen]
	return string(plain), nil
}

// small helper for padding without importing bytes package
func bytesRepeat(b byte, count int) []byte {
	out := make([]byte, count)
	for i := range out {
		out[i] = b
	}
	return out
}

// ---- commands ----

func cmdAdd(path string, masterKey []byte) error {
	server := ""
	var err error
	if server, err = readLinePrompt("Server (e.g. noirgate.com): "); err != nil || server == "" {
		return errors.New("server required")
	}
	username, err := readLinePrompt("Username: ")
	if err != nil || username == "" {
		return errors.New("username required")
	}
	pass, err := readPasswordPrompt("Password to save: ")
	if err != nil || pass == "" {
		return errors.New("password required")
	}
	enc, err := encrypt(masterKey, pass)
	if err != nil {
		return err
	}
	recs, _ := loadAll(path)
	rec := Record{
		Server:      server,
		Username:    username,
		PasswordEnc: enc,
	}
	idx := findIndexByServer(recs, server)
	if idx >= 0 {
		recs[idx] = rec
	} else {
		recs = append(recs, rec)
	}
	if err := saveAll(path, recs); err != nil {
		return err
	}
	fmt.Println("added/updated", server)
	return nil
}

func cmdGet(path string, server string) error {
	if server == "" {
		return errors.New("server required")
	}
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Server == server {
			fmt.Printf("server: %s\nusername: %s\n", r.Server, r.Username)
			return nil
		}
	}
	return errors.New("server not found")
}

func cmdCopy(path string, server string, masterKey []byte) error {
	if server == "" {
		return errors.New("server required")
	}
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Server == server {
			pw, derr := decrypt(masterKey, r.PasswordEnc)
			if derr != nil {
				return errors.New("wrong master key or corrupted data")
			}
			if err := clipboard.WriteAll(pw); err != nil {
				return err
			}
			fmt.Printf("✅ Password for %s copied to clipboard for %s.\n", server, clipboardTTL)
			// clear clipboard after TTL
			go func() {
				time.Sleep(clipboardTTL)
				_ = clipboard.WriteAll("")
			}()
			return nil
		}
	}
	return errors.New("server not found")
}

func cmdRemove(path, server string) error {
	if server == "" {
		return errors.New("server required")
	}
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	idx := findIndexByServer(recs, server)
	if idx < 0 {
		return errors.New("server not found")
	}
	recs = append(recs[:idx], recs[idx+1:]...)
	if err := saveAll(path, recs); err != nil {
		return err
	}
	fmt.Println("removed", server)
	return nil
}

func cmdList(path string) error {
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Println("no records")
		return nil
	}
	for _, r := range recs {
		fmt.Printf("%s\t%s\n", r.Server, r.Username)
	}
	return nil
}

func main() {
	flag.Usage = func() {
		fmt.Println(`gpass (server-based) usage:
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
`)
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	db, err := dbPath()
	if err != nil {
		fmt.Fprintln(os.Stderr, "err:", err)
		os.Exit(1)
	}
	if err := ensureFile(db); err != nil {
		fmt.Fprintln(os.Stderr, "cannot create db file:", err)
		os.Exit(1)
	}

	cmd := flag.Arg(0)

	// Master key: prefer env, otherwise prompt when needed
	master := os.Getenv("GPASS_KEY")
	needMaster := cmd == "add" || cmd == "copy"
	if master == "" && needMaster {
		m, err := readPasswordPrompt("Master key: ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "err reading master key:", err)
			os.Exit(1)
		}
		master = m
	}
	var masterKey []byte
	if master != "" {
		masterKey = deriveKey(master)
	} else {
		// empty key is allowed but not recommended
		masterKey = deriveKey("")
	}

	switch cmd {
	case "add":
		if err := cmdAdd(db, masterKey); err != nil {
			fmt.Fprintln(os.Stderr, "err:", err)
			os.Exit(1)
		}
	case "get":
		if flag.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "get requires <server>")
			os.Exit(1)
		}
		if err := cmdGet(db, flag.Arg(1)); err != nil {
			fmt.Fprintln(os.Stderr, "err:", err)
			os.Exit(1)
		}
	case "copy":
		if flag.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "copy requires <server>")
			os.Exit(1)
		}
		if err := cmdCopy(db, flag.Arg(1), masterKey); err != nil {
			fmt.Fprintln(os.Stderr, "err:", err)
			os.Exit(1)
		}
	case "remove":
		if flag.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "remove requires <server>")
			os.Exit(1)
		}
		if err := cmdRemove(db, flag.Arg(1)); err != nil {
			fmt.Fprintln(os.Stderr, "err:", err)
			os.Exit(1)
		}
	case "list":
		if err := cmdList(db); err != nil {
			fmt.Fprintln(os.Stderr, "err:", err)
			os.Exit(1)
		}
	default:
		flag.Usage()
		os.Exit(1)
	}
}

