package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
)

const maxJSONBodyBytes = 1 << 20

var ErrUnsupportedMediaType = errors.New("unsupported media type")

func DecodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || mediaType != "application/json" {
			return ErrUnsupportedMediaType
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode JSON body: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request body must contain one JSON value")
		}
		return fmt.Errorf("decode trailing JSON body: %w", err)
	}
	return nil
}

// DecodeRequest writes the standard API error and returns false on invalid input.
func DecodeRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	if err := DecodeJSON(w, r, target); errors.Is(err, ErrUnsupportedMediaType) {
		ErrorRequest(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	} else if err != nil {
		ErrorRequest(w, r, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}
