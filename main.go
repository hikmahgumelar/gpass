package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"golang.org/x/term"
	"syscall"
)

const (
	defaultFileName = ".gpassdb"
	filePerm        = 0600
)

type Record struct {
	Username    string `json:"username"`
	PasswordEnc string `json:"password_enc"`
	Server      string `json:"server"`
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
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, filePerm)
		if err != nil {
			return err
		}
		return f.Close()
	}
	_ = os.Chmod(path, filePerm)
	return nil
}

func deriveKey(master string) []byte {
	h := sha256.Sum256([]byte(master))
	return h[:]
}

func encryptAES(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	plainBytes := []byte(plain)
	// PKCS7 pad
	padLen := aes.BlockSize - len(plainBytes)%aes.BlockSize
	padding := bytes.Repeat([]byte{byte(padLen)}, padLen)
	padded := append(plainBytes, padding...)
	ciphertext := make([]byte, len(padded))
	iv := key[:aes.BlockSize]
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptAES(key []byte, cipherB64 string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return "", err
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext not multiple of block size")
	}
	iv := key[:aes.BlockSize]
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(ciphertext, ciphertext)
	// unpad
	padLen := int(ciphertext[len(ciphertext)-1])
	if padLen > aes.BlockSize || padLen == 0 {
		return "", errors.New("invalid padding")
	}
	plain := ciphertext[:len(ciphertext)-padLen]
	return string(plain), nil
}

func readPasswordPrompt(prompt string) (string, error) {
	fmt.Print(prompt)
	pw, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

func loadAll(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Record
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line != "" {
			var rec Record
			if jerr := json.Unmarshal([]byte(line), &rec); jerr == nil {
				out = append(out, rec)
			}
		}
		if err == io.EOF {
			break
		}
	}
	return out, nil
}

func saveAll(path string, recs []Record) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, filePerm)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, r := range recs {
		b, _ := json.Marshal(r)
		w.WriteString(string(b) + "\n")
	}
	w.Flush()
	f.Close()
	return os.Rename(tmp, path)
}

func findIndexByUsername(recs []Record, username string) int {
	for i, r := range recs {
		if r.Username == username {
			return i
		}
	}
	return -1
}

// ---- commands ----
func cmdAdd(path, username, server string, key []byte) error {
	if username == "" || server == "" {
		return errors.New("username and server required")
	}
	pw, err := readPasswordPrompt("Password to save: ")
	if err != nil {
		return err
	}
	enc, err := encryptAES(key, pw)
	if err != nil {
		return err
	}
	recs, _ := loadAll(path)
	rec := Record{Username: username, PasswordEnc: enc, Server: server}
	idx := findIndexByUsername(recs, username)
	if idx >= 0 {
		recs[idx] = rec
	} else {
		recs = append(recs, rec)
	}
	return saveAll(path, recs)
}

func cmdGet(path, username string) error {
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Username == username {
			fmt.Printf("username: %s\nserver: %s\n", r.Username, r.Server)
			return nil
		}
	}
	return errors.New("user not found")
}

func cmdCopy(path, username string, key []byte) error {
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Username == username {
			pw, err := decryptAES(key, r.PasswordEnc)
			if err != nil {
				return errors.New("wrong master key or corrupted data")
			}
			clipboard.WriteAll(pw)
			fmt.Println("✅ Password copied to clipboard for 30 seconds.")
			time.AfterFunc(30*time.Second, func() {
				clipboard.WriteAll("")
			})
			return nil
		}
	}
	return errors.New("user not found")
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
		fmt.Printf("%s\t%s\n", r.Username, r.Server)
	}
	return nil
}

func cmdRemove(path, username string) error {
	recs, err := loadAll(path)
	if err != nil {
		return err
	}
	idx := findIndexByUsername(recs, username)
	if idx < 0 {
		return errors.New("user not found")
	}
	recs = append(recs[:idx], recs[idx+1:]...)
	return saveAll(path, recs)
}

func main() {
	flag.Usage = func() {
		fmt.Println(`Usage:
  gpass add <username> <server>   # add/update password (prompts hidden)
  gpass get <username>            # show username + server
  gpass copy <username>           # copy password to clipboard for 30s
  gpass remove <username>         # remove record
  gpass list                      # list all

Env:
  GPASS_KEY   master key for encryption (prompted if not set)
  GPASS_DB    optional custom db path

Example:
  export GPASS_KEY="mySecretKey123"
  gpass add alice example.com
  gpass copy alice
`)
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	db, _ := dbPath()
	_ = ensureFile(db)

	master := os.Getenv("GPASS_KEY")
	if master == "" && flag.Arg(0) != "list" && flag.Arg(0) != "get" {
		m, err := readPasswordPrompt("Master key: ")
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		master = m
	}
	key := deriveKey(master)

	cmd := flag.Arg(0)
	switch cmd {
	case "add":
		if flag.NArg() != 3 {
			fmt.Println("add requires <username> <server>")
			os.Exit(1)
		}
		if err := cmdAdd(db, flag.Arg(1), flag.Arg(2), key); err != nil {
			fmt.Println("err:", err)
			os.Exit(1)
		}
		fmt.Println("added/updated", flag.Arg(1))
	case "get":
		if flag.NArg() != 2 {
			fmt.Println("get requires <username>")
			os.Exit(1)
		}
		if err := cmdGet(db, flag.Arg(1)); err != nil {
			fmt.Println("err:", err)
			os.Exit(1)
		}
	case "copy":
		if flag.NArg() != 2 {
			fmt.Println("copy requires <username>")
			os.Exit(1)
		}
		if err := cmdCopy(db, flag.Arg(1), key); err != nil {
			fmt.Println("err:", err)
			os.Exit(1)
		}
	case "list":
		_ = cmdList(db)
	case "remove":
		if flag.NArg() != 2 {
			fmt.Println("remove requires <username>")
			os.Exit(1)
		}
		if err := cmdRemove(db, flag.Arg(1)); err != nil {
			fmt.Println("err:", err)
			os.Exit(1)
		}
		fmt.Println("removed", flag.Arg(1))
	default:
		flag.Usage()
	}
}

