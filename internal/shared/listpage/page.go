// Package listpage carries an opt-in page for one collection. Related lookups
// (e.g. authorization, release enrichment) must not inherit its filter.
package listpage

import "context"

type Query struct {
	Collection, Search, After, ID, ApplicationID, Eligibility string
	Limit                                                     int
	AllowedProjects                                           []string
}
type key struct{}

func With(ctx context.Context, q Query) context.Context { return context.WithValue(ctx, key{}, q) }
func From(ctx context.Context, collection string) (Query, bool) {
	q, ok := ctx.Value(key{}).(Query)
	return q, ok && q.Collection == collection
}
