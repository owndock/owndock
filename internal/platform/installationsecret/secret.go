package installationsecret

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const keyBytes = 32

type document struct {
	ID        string    `bson:"_id"`
	Value     []byte    `bson:"value"`
	CreatedAt time.Time `bson:"created_at"`
}

// Resolve returns one installation-wide secret. The MongoDB _id constraint
// makes first creation safe when multiple Server replicas start together.
// The secret stays on the trusted control plane and is never exposed through
// an API or written to logs.
func Resolve(ctx context.Context, database *mongo.Database, name string) ([]byte, error) {
	name = strings.TrimSpace(name)
	if database == nil || name == "" || len(name) > 128 {
		return nil, errors.New("installation secret request is invalid")
	}
	collection := database.Collection("installation_secrets")
	value, err := read(ctx, collection, name)
	if err == nil {
		return value, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, err
	}
	value = make([]byte, keyBytes)
	if _, err := rand.Read(value); err != nil {
		return nil, fmt.Errorf("generate installation secret: %w", err)
	}
	_, err = collection.InsertOne(ctx, document{ID: name, Value: value, CreatedAt: time.Now().UTC()})
	if err == nil {
		return append([]byte(nil), value...), nil
	}
	if !mongo.IsDuplicateKeyError(err) {
		return nil, fmt.Errorf("create installation secret: %w", err)
	}
	return read(ctx, collection, name)
}

func read(ctx context.Context, collection *mongo.Collection, name string) ([]byte, error) {
	var stored document
	if err := collection.FindOne(ctx, bson.D{{Key: "_id", Value: name}}).Decode(&stored); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, mongo.ErrNoDocuments
		}
		return nil, fmt.Errorf("read installation secret: %w", err)
	}
	if stored.ID != name || len(stored.Value) != keyBytes {
		return nil, errors.New("installation secret is invalid")
	}
	return append([]byte(nil), stored.Value...), nil
}
