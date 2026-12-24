package data

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"os"
	"time"

	"github.com/pquerna/otp/totp"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/shared/security"
)

type enrollment struct {
	Managed bool      `bson:"managed"`
	Active  []byte    `bson:"active,omitempty"`
	Pending []byte    `bson:"pending,omitempty"`
	Session string    `bson:"session,omitempty"`
	Expires time.Time `bson:"expires,omitempty"`
	Changed time.Time `bson:"changed,omitempty"`
}

func enrollmentCipher() (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("OWNDOCK_TERMINAL_TOTP_KEY"))
	if err != nil || len(key) != 32 {
		return nil, biz.ErrTerminalUnavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (a AdminOTP) load(ctx context.Context, id string) (enrollment, error) {
	var e enrollment
	if a.DB == nil {
		return e, biz.ErrTerminalUnavailable
	}
	err := a.DB.Collection("terminal_authenticators").FindOne(ctx, bson.M{"_id": id}).Decode(&e)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return enrollment{}, nil
	}
	return e, err
}
func (e enrollment) secret(id string) (string, error) {
	if !e.Managed {
		return os.Getenv("OWNDOCK_ADMIN_TOTP_" + id), nil
	}
	if len(e.Active) == 0 {
		return "", nil
	}
	c, err := enrollmentCipher()
	if err != nil {
		return "", err
	}
	plain, err := c.Open(nil, nil, e.Active, []byte(id))
	return string(plain), err
}
func (a AdminOTP) Manage(ctx context.Context, p security.Principal, r biz.Enrollment) (biz.EnrollmentResult, error) {
	var out biz.EnrollmentResult
	id := p.OrganizationID + "_" + p.UserID
	e, err := a.load(ctx, id)
	if err != nil {
		return out, err
	}
	secret, err := e.secret(id)
	if err != nil {
		return out, err
	}
	out.Bound = secret != ""
	if r.Action == "status" {
		return out, nil
	}
	c, err := enrollmentCipher()
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	switch r.Action {
	case "bind", "reset", "unbind":
		if (r.Action == "bind") == out.Bound {
			return out, biz.ErrVerification
		}
		if out.Bound && a.Consume(ctx, p, r.Code) != nil {
			return out, biz.ErrVerification
		}
		if r.Action == "unbind" {
			e = enrollment{Managed: true, Changed: now}
			out.Bound = false
		} else {
			key, err := totp.Generate(totp.GenerateOpts{Issuer: "OwnDock", AccountName: p.Email})
			if err != nil {
				return out, err
			}
			e.Pending = c.Seal(nil, nil, []byte(key.Secret()), []byte(id+":"+p.SessionID))
			e.Session = p.SessionID
			e.Expires = now.Add(5 * time.Minute)
			out.URI = key.URL()
		}
	case "confirm":
		if e.Session != p.SessionID || !now.Before(e.Expires) || len(e.Pending) == 0 {
			return out, biz.ErrVerification
		}
		next, err := c.Open(nil, nil, e.Pending, []byte(id+":"+p.SessionID))
		if err != nil || !validCode(string(next), r.Code, now) {
			return out, biz.ErrVerification
		}
		e = enrollment{Managed: true, Active: c.Seal(nil, nil, next, []byte(id)), Changed: now}
		out.Bound = true
		_, err = a.DB.Collection("terminal_totp_counters").UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$max": bson.M{"step": now.Unix() / 30}}, options.UpdateOne().SetUpsert(true))
		if err != nil {
			return out, err
		}
	default:
		return out, biz.ErrInvalidSession
	}
	_, err = a.DB.Collection("terminal_authenticators").ReplaceOne(ctx, bson.M{"_id": id}, e, options.Replace().SetUpsert(true))
	return out, err
}

func (a AdminOTP) ActiveAt(ctx context.Context, p security.Principal, created time.Time) bool {
	e, err := a.load(ctx, p.OrganizationID+"_"+p.UserID)
	return err == nil && (!e.Managed || len(e.Active) > 0 && !created.Before(e.Changed))
}
