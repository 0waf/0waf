package api

import (
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

type bodyReadError struct {
	status int
	detail string
}

func readBoundedJSONBody(
	w http.ResponseWriter,
	r *http.Request,
	maxBytes int64,
) ([]byte, *bodyReadError) {
	if r.Body == nil {
		return nil, nil
	}
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || mediaType != "application/json" {
			return nil, &bodyReadError{
				status: http.StatusUnsupportedMediaType,
				detail: "Content-Type 必须为 application/json",
			}
		}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, &bodyReadError{
				status: http.StatusRequestEntityTooLarge,
				detail: "请求体过大",
			}
		}
		return nil, &bodyReadError{
			status: http.StatusBadRequest,
			detail: "无法读取请求体：" + err.Error(),
		}
	}
	return data, nil
}

// readJSONBodyBytes validates the Content-Type and reads a bounded JSON body.
func (a *API) readJSONBodyBytes(
	w http.ResponseWriter,
	r *http.Request,
	maxBytes int64,
) ([]byte, bool) {
	data, failure := readBoundedJSONBody(w, r, maxBytes)
	if failure != nil {
		a.writeProblem(w, r, failure.status, failure.detail)
		return nil, false
	}
	return data, true
}

// decodeStrictJSON decodes exactly one JSON value into dst and reports a
// uniform problem response on failure.
func (a *API) decodeStrictJSON(
	w http.ResponseWriter,
	r *http.Request,
	data []byte,
	dst any,
) bool {
	if err := jsonstrict.Decode(data, dst); err != nil {
		a.writeJSONDecodeProblem(w, r, err)
		return false
	}
	return true
}

func (a *API) writeJSONDecodeProblem(
	w http.ResponseWriter,
	r *http.Request,
	err error,
) {
	if errors.Is(err, jsonstrict.ErrMultipleValues) || jsonstrict.IsTrailing(err) {
		a.writeProblem(w, r, http.StatusBadRequest, "请求体必须包含且仅包含一个 JSON 对象")
	} else {
		a.writeProblem(w, r, http.StatusBadRequest, "JSON 请求无效："+err.Error())
	}
}

// decodeJSONBody reads and strictly decodes one JSON object into dst.
func (a *API) decodeJSONBody(
	w http.ResponseWriter,
	r *http.Request,
	maxBytes int64,
	dst any,
) bool {
	data, ok := a.readJSONBodyBytes(w, r, maxBytes)
	if !ok {
		return false
	}
	return a.decodeStrictJSON(w, r, data, dst)
}
