// Optional memory profile for the dedicated 2 GiB control host.
package main

import (
	"context"
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"os"
	"strings"
	"time"
)

type status struct {
	Engine struct {
		Name string `bson:"name"`
	} `bson:"storageEngine"`
	Wired struct {
		Cache struct {
			Max int64 `bson:"maximum bytes configured"`
		} `bson:"cache"`
	} `bson:"wiredTiger"`
}

func tune(run func(bson.D, *status) error) error {
	const target = 128 << 20
	read := func() (int64, error) {
		var s status
		if err := run(bson.D{{Key: "serverStatus", Value: 1}}, &s); err != nil {
			return 0, err
		}
		if s.Engine.Name != "wiredTiger" || s.Wired.Cache.Max <= 0 {
			return 0, errors.New("unexpected engine")
		}
		return s.Wired.Cache.Max, nil
	}
	size, err := read()
	if err != nil || size <= target {
		return err
	}
	if size != 256<<20 {
		return errors.New("custom cache size")
	}
	if err = run(bson.D{{Key: "setParameter", Value: 1}, {Key: "wiredTigerEngineRuntimeConfig", Value: "cache_size=128M"}}, nil); err != nil {
		return err
	}
	size, err = read()
	if err != nil || size != target {
		return errors.New("cache setting not confirmed")
	}
	return nil
}

// Opt in only for the dedicated 128 MiB profile. Leave other custom sizes alone.
func releaseIdle(run func(bson.D, *status) error) error {
	var s status
	if err := run(bson.D{{Key: "serverStatus", Value: 1}}, &s); err != nil {
		return err
	}
	if s.Engine.Name != "wiredTiger" || s.Wired.Cache.Max != 128<<20 {
		return nil
	}
	return run(bson.D{{Key: "setParameter", Value: 1}, {Key: "tcmallocAggressiveMemoryDecommit", Value: 1}}, nil)
}

func apply(ctx context.Context, file string) error {
	pass, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:27137/?directConnection=true").SetMaxPoolSize(1).SetAuth(options.Credential{Username: "odAdmin", Password: strings.TrimSpace(string(pass)), AuthSource: "admin"}))
	if err != nil {
		return err
	}
	defer c.Disconnect(ctx)
	run := func(cmd bson.D, out *status) error {
		res := c.Database("admin").RunCommand(ctx, cmd)
		if out == nil {
			return res.Err()
		}
		return res.Decode(out)
	}
	if err := tune(run); err != nil {
		return err
	}
	return releaseIdle(run)
}
func main() {
	if apply(context.Background(), "/var/lib/owndock-control/db.pass") != nil {
		fmt.Fprintln(os.Stderr, "control cache profile unavailable")
		os.Exit(1)
	}
}
