package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/controlplane/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type templateDocument struct {
	ID             string                 `bson:"_id"`
	OrganizationID string                 `bson:"organization_id"`
	TemplateID     string                 `bson:"template_id"`
	Version        uint64                 `bson:"version"`
	Name           localizedTextDocument  `bson:"name"`
	Description    localizedTextDocument  `bson:"description"`
	Preset         templatePresetDocument `bson:"preset"`
	CreatedBy      string                 `bson:"created_by"`
	CreatedAt      time.Time              `bson:"created_at"`
	UpdatedBy      string                 `bson:"updated_by"`
	UpdatedAt      time.Time              `bson:"updated_at"`
}

type localizedTextDocument struct {
	English           string `bson:"en_us"`
	SimplifiedChinese string `bson:"zh_cn"`
}

type templatePresetDocument struct {
	DockerfilePath string              `bson:"dockerfile_path"`
	ContextPath    string              `bson:"context_path"`
	RuntimeSpec    runtimeSpecDocument `bson:"runtime_spec"`
}

func (s *MongoStore) ListTemplates(ctx context.Context, organizationID string) ([]biz.Template, error) {
	builtIns, err := s.builtIns.ListTemplates(ctx, organizationID)
	if err != nil {
		return nil, err
	}
	cursor, err := s.templates.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}},
		options.Find().SetSort(bson.D{{Key: "template_id", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("find custom templates: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []templateDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode custom templates: %w", err)
	}
	items := append([]biz.Template(nil), builtIns...)
	for _, document := range documents {
		item, normalizeErr := biz.NormalizeTemplate(document.domain())
		if normalizeErr != nil {
			return nil, normalizeErr
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *MongoStore) GetTemplate(ctx context.Context, organizationID, templateID string) (biz.Template, error) {
	if item, err := s.builtIns.GetTemplate(ctx, organizationID, templateID); err == nil {
		return item, nil
	} else if !errors.Is(err, biz.ErrNotFound) {
		return biz.Template{}, err
	}
	var document templateDocument
	err := s.templates.FindOne(ctx, bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "template_id", Value: templateID},
	}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Template{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Template{}, fmt.Errorf("get custom template: %w", err)
	}
	return biz.NormalizeTemplate(document.domain())
}

func (s *MongoStore) CreateTemplate(
	ctx context.Context, organizationID string, item biz.Template, actorID string, now time.Time,
) (biz.Template, error) {
	document := templateDocumentFromDomain(organizationID, item, actorID, now)
	_, err := s.templates.InsertOne(ctx, document)
	if mongo.IsDuplicateKeyError(err) {
		return biz.Template{}, biz.ErrTemplateConflict
	}
	if err != nil {
		return biz.Template{}, fmt.Errorf("insert custom template: %w", err)
	}
	return item, nil
}

func (s *MongoStore) UpdateTemplate(
	ctx context.Context, organizationID string, item biz.Template, expectedVersion uint64,
	actorID string, now time.Time,
) (biz.Template, error) {
	document := templateDocumentFromDomain(organizationID, item, actorID, now)
	result, err := s.templates.UpdateOne(ctx, bson.D{
		{Key: "organization_id", Value: organizationID},
		{Key: "template_id", Value: item.ID},
		{Key: "version", Value: expectedVersion},
	}, bson.D{{Key: "$set", Value: bson.D{
		{Key: "version", Value: document.Version},
		{Key: "name", Value: document.Name},
		{Key: "description", Value: document.Description},
		{Key: "preset", Value: document.Preset},
		{Key: "updated_by", Value: actorID},
		{Key: "updated_at", Value: now},
	}}})
	if err != nil {
		return biz.Template{}, fmt.Errorf("update custom template: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.Template{}, biz.ErrTemplateConflict
	}
	return item, nil
}

func templateDocumentFromDomain(
	organizationID string, item biz.Template, actorID string, now time.Time,
) templateDocument {
	return templateDocument{
		ID: organizationID + ":" + item.ID, OrganizationID: organizationID,
		TemplateID: item.ID, Version: item.Version,
		Name: localizedTextDocument{
			English: item.Name.English, SimplifiedChinese: item.Name.SimplifiedChinese,
		},
		Description: localizedTextDocument{
			English: item.Description.English, SimplifiedChinese: item.Description.SimplifiedChinese,
		},
		Preset: templatePresetDocument{
			DockerfilePath: item.Preset.DockerfilePath,
			ContextPath:    item.Preset.ContextPath,
			RuntimeSpec:    runtimeSpecDocumentFromDomain(item.Preset.RuntimeSpec),
		},
		CreatedBy: actorID, CreatedAt: now, UpdatedBy: actorID, UpdatedAt: now,
	}
}

func (d templateDocument) domain() biz.Template {
	return biz.Template{
		ID: d.TemplateID, Version: d.Version,
		Name: biz.LocalizedText{
			English: d.Name.English, SimplifiedChinese: d.Name.SimplifiedChinese,
		},
		Description: biz.LocalizedText{
			English: d.Description.English, SimplifiedChinese: d.Description.SimplifiedChinese,
		},
		Preset: biz.TemplatePreset{
			DockerfilePath: d.Preset.DockerfilePath,
			ContextPath:    d.Preset.ContextPath,
			RuntimeSpec:    d.Preset.RuntimeSpec.domain(),
		},
	}
}
