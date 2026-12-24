package data

import (
	"context"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/shared/security"
)

type AdminOTP struct{ DB *mongo.Database }

func (a AdminOTP) Consume(ctx context.Context, p security.Principal, code string) error {
	id := p.OrganizationID + "_" + p.UserID
	e, err := a.load(ctx, id)
	if err != nil {
		return biz.ErrVerification
	}
	secret, err := e.secret(id)
	if err != nil {
		return biz.ErrVerification
	}
	now := time.Now().UTC()
	if !validCode(secret, code, now) {
		return biz.ErrVerification
	}
	// A concurrent or repeated use fails on the unique _id even across API replicas.
	step := now.Unix() / 30
	result, err := a.DB.Collection("terminal_totp_counters").UpdateOne(ctx, bson.M{"_id": id, "step": bson.M{"$lt": step}}, bson.M{"$set": bson.M{"step": step}}, options.UpdateOne().SetUpsert(true))
	if err != nil || result.ModifiedCount+result.UpsertedCount != 1 {
		return biz.ErrVerification
	}
	return nil
}

func validCode(secret, code string, now time.Time) bool {
	if len(secret) < 32 || len(code) != 6 {
		return false
	}
	valid, err := totp.ValidateCustom(code, secret, now, totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	return err == nil && valid
}
