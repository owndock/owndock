// Command terminal-enroll provisions a per-owner authenticator on a trusted workstation.
package main

import (
	"flag"
	"fmt"
	"image/png"
	"os"
	"path/filepath"

	"github.com/pquerna/otp/totp"
)

func main() {
	account := flag.String("account", "", "Authenticator account label")
	dir := flag.String("out", "", "New private directory")
	flag.Parse()
	if *account == "" || *dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := provision(*account, *dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func provision(account, dir string) error {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "OwnDock", AccountName: account})
	if err != nil {
		return err
	}
	img, err := key.Image(400, 400)
	if err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "secret"), []byte(key.Secret()), 0600); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "scan.png"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err = png.Encode(f, img); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
