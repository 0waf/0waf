package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/id"
)

const maxResourceRequestBytes = 1 << 20

func (a *API) handleListeners(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		listeners, err := a.store.ListListeners(r.Context())
		if err != nil {
			a.logger.Error("list listeners", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法获取监听器列表")
			return
		}
		a.writeJSON(w, http.StatusOK, listeners)
	case http.MethodPost:
		a.createListener(w, r)
	}
}

func (a *API) createListener(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "listener.create", "listener", "")

	var input createListenerRequest
	if !a.decodeResourceJSON(w, r, &input) {
		return
	}
	listenerID, err := id.NewListenerID()
	if err != nil {
		a.logger.Error("generate listener id", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成监听器 ID")
		return
	}
	now := a.utcNowNano()
	listener, ok := a.normalizeListenerOrProblem(w, r, store.Listener{
		ID:          listenerID,
		BindAddress: input.BindAddress,
		Port:        input.Port,
		Protocol:    input.Protocol,
		HTTP2:       input.HTTP2,
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if !ok {
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	if !a.ensureListenerAddressFree(w, r, state, listener.BindAddress, listener.Port, "") {
		return
	}
	candidate := state.copy()
	candidate.listeners = append(candidate.listeners, listener)
	candidate.sort()

	var created store.Listener
	if err := a.applyStateAndCommit(
		r.Context(),
		applyTrigger{kind: store.TriggerKindListener, listenerID: listener.ID},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			saved, err := a.store.CreateListenerWithApply(ctx, listener, &record)
			if err != nil {
				return err
			}
			created = saved
			return nil
		},
	); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	setAuditResourceID(r, created.ID)
	createdHash, ok := a.auditHashOrProblem(w, r, created)
	if !ok {
		return
	}
	setAuditHashes(r, "", createdHash)
	w.Header().Set("Location", "/api/v1/listeners/"+created.ID)
	a.writeResourceJSON(w, r, http.StatusCreated, created)
}

func (a *API) handleListener(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getListener(w, r)
	case http.MethodPatch:
		a.patchListener(w, r)
	case http.MethodDelete:
		a.deleteListener(w, r)
	}
}

func (a *API) getListener(w http.ResponseWriter, r *http.Request) {
	listener, err := a.store.GetListener(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeStoreError(w, r, err, "监听器不存在")
		return
	}
	a.writeResourceJSON(w, r, http.StatusOK, listener)
}

func (a *API) patchListener(w http.ResponseWriter, r *http.Request) {
	listenerID := r.PathValue("id")
	setAuditAction(r, "listener.update", "listener", listenerID)

	var input patchListenerRequest
	if !a.decodeResourceJSON(w, r, &input) {
		return
	}
	if !input.hasChanges() {
		a.writeProblem(w, r, http.StatusBadRequest, "请求必须至少包含一个可修改字段")
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	index := findListenerIndex(state, listenerID)
	if index < 0 {
		a.writeProblem(w, r, http.StatusNotFound, "监听器不存在")
		return
	}
	current := state.listeners[index]
	if !a.checkIfMatch(w, r, current) {
		return
	}
	currentHash, ok := a.auditHashOrProblem(w, r, current)
	if !ok {
		return
	}
	setAuditHashes(r, currentHash, "")

	next := current
	if input.BindAddress != nil {
		next.BindAddress = *input.BindAddress
	}
	if input.Port != nil {
		next.Port = *input.Port
	}
	if input.Protocol != nil {
		next.Protocol = *input.Protocol
	}
	if input.HTTP2 != nil {
		next.HTTP2 = *input.HTTP2
	}
	normalized, ok := a.normalizeListenerOrProblem(w, r, next)
	if !ok {
		return
	}
	normalizedHash, ok := a.auditHashOrProblem(w, r, normalized)
	if !ok {
		return
	}
	if normalizedHash == currentHash {
		a.writeResourceJSON(w, r, http.StatusOK, current)
		return
	}
	normalized.CreatedAt = current.CreatedAt
	normalized.UpdatedAt = a.utcNowNano()
	if !a.ensureListenerAddressFree(w, r, state, normalized.BindAddress, normalized.Port, listenerID) {
		return
	}
	candidate := state.copy()
	candidate.listeners[index] = normalized

	var updated store.Listener
	if err := a.applyStateAndCommit(
		r.Context(),
		applyTrigger{kind: store.TriggerKindListener, listenerID: normalized.ID},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			saved, err := a.store.UpdateListenerWithApply(
				ctx,
				normalized,
				current.UpdatedAt,
				&record,
			)
			if err != nil {
				return err
			}
			updated = saved
			return nil
		},
	); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	updatedHash, ok := a.auditHashOrProblem(w, r, updated)
	if !ok {
		return
	}
	setAuditHashes(r, currentHash, updatedHash)
	a.writeResourceJSON(w, r, http.StatusOK, updated)
}

func (a *API) deleteListener(w http.ResponseWriter, r *http.Request) {
	listenerID := r.PathValue("id")
	setAuditAction(r, "listener.delete", "listener", listenerID)

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	index := findListenerIndex(state, listenerID)
	if index < 0 {
		a.writeProblem(w, r, http.StatusNotFound, "监听器不存在")
		return
	}
	current := state.listeners[index]
	if !a.checkIfMatch(w, r, current) {
		return
	}
	currentHash, ok := a.auditHashOrProblem(w, r, current)
	if !ok {
		return
	}
	setAuditHashes(r, currentHash, "")
	if siteNames := listenerSiteNames(state, listenerID); len(siteNames) > 0 {
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(
			w,
			r,
			http.StatusConflict,
			"监听器仍被生效站点引用，无法删除："+strings.Join(siteNames, "、"),
		)
		return
	}
	candidate := state.copy()
	candidate.listeners = append(candidate.listeners[:index], candidate.listeners[index+1:]...)
	if err := a.applyStateAndCommit(
		r.Context(),
		applyTrigger{kind: store.TriggerKindListener, listenerID: listenerID},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			return a.store.DeleteListenerWithApply(ctx, listenerID, current.UpdatedAt, &record)
		},
	); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) normalizeListenerOrProblem(
	w http.ResponseWriter,
	r *http.Request,
	listener store.Listener,
) (store.Listener, bool) {
	normalized, err := domain.NormalizeListener(listener)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "监听器配置无效："+err.Error())
		return store.Listener{}, false
	}
	return normalized, true
}

func (a *API) ensureListenerAddressFree(
	w http.ResponseWriter,
	r *http.Request,
	state applyState,
	address string,
	port int,
	skipID string,
) bool {
	for _, existing := range state.listeners {
		if existing.ID == skipID {
			continue
		}
		if existing.BindAddress == address && existing.Port == port {
			setAuditErrorCode(r, auditErrConflict)
			a.writeProblem(
				w,
				r,
				http.StatusConflict,
				fmt.Sprintf("监听地址 %s 已被占用", domain.FormatListenAddress(address, port)),
			)
			return false
		}
	}
	return true
}

func findListenerIndex(state applyState, listenerID string) int {
	for index := range state.listeners {
		if state.listeners[index].ID == listenerID {
			return index
		}
	}
	return -1
}

func listenerSiteNames(state applyState, listenerID string) []string {
	users := make([]string, 0)
	for _, site := range state.sites {
		for _, boundListenerID := range site.Config.ListenerIDs {
			if boundListenerID == listenerID {
				users = append(users, site.Site.Name)
				break
			}
		}
	}
	return users
}

func (a *API) decodeResourceJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	return a.decodeJSONBody(w, r, maxResourceRequestBytes, value)
}

func (a *API) writeResourceJSON(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	value any,
) {
	a.writeJSONWithResourceETag(w, r, status, value, value, "无法编码资源")
}

// writeJSONWithResourceETag computes an ETag from etagSource and writes
// writeValue with that ETag. The two may differ when the response body carries
// a different shape than the record whose version it reflects.
func (a *API) writeJSONWithResourceETag(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	etagSource any,
	writeValue any,
	errDetail string,
) {
	etag, err := resourceETag(etagSource)
	if err != nil {
		a.logger.Error("compute resource ETag", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, errDetail)
		return
	}
	a.writeJSONWithETag(w, status, etag, writeValue)
}

// writeJSONWithETag sets the ETag header and writes the response body.
func (a *API) writeJSONWithETag(
	w http.ResponseWriter,
	status int,
	etag string,
	value any,
) {
	w.Header().Set("ETag", etag)
	a.writeJSON(w, status, value)
}

func (a *API) checkIfMatch(w http.ResponseWriter, r *http.Request, value any) bool {
	return a.checkIfMatchResource(w, r, value, "无法编码资源")
}

// checkIfMatchResource validates If-Match against the ETag of etagSource.
func (a *API) checkIfMatchResource(
	w http.ResponseWriter,
	r *http.Request,
	etagSource any,
	errDetail string,
) bool {
	currentETag, err := resourceETag(etagSource)
	if err != nil {
		a.logger.Error("compute resource ETag", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, errDetail)
		return false
	}
	return a.checkIfMatchETag(w, r, currentETag)
}

func (a *API) checkIfMatchETag(
	w http.ResponseWriter,
	r *http.Request,
	currentETag string,
) bool {
	expected, present, err := parseIfMatchETag(r.Header.Get("If-Match"))
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return false
	}
	if !present || expected == currentETag {
		return true
	}
	w.Header().Set("ETag", currentETag)
	a.writeProblem(w, r, http.StatusPreconditionFailed, "内容已被其他操作更新，请重新加载后再试")
	return false
}

func parseIfMatchETag(value string) (string, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return "", false, nil
	}
	if strings.HasPrefix(value, "W/") {
		return "", false, errors.New("If-Match 必须是强 ETag")
	}
	if !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) ||
		len(value) < 2 {
		return "", false, errors.New("If-Match 必须包含一个带引号的强 ETag")
	}
	if strings.ContainsAny(value[1:len(value)-1], `",`) {
		return "", false, errors.New("If-Match 必须且只能包含一个 ETag")
	}
	return value, true, nil
}

func resourceETag(value any) (string, error) {
	hash, err := resourceJSONHash(value)
	if err != nil {
		return "", err
	}
	return `"` + hash + `"`, nil
}

func resourceJSONHash(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("marshal resource: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func auditHash(value any) (string, error) {
	return resourceJSONHash(value)
}

// auditHashOrProblem computes an audit hash, writing a problem response on
// failure and reporting whether the caller should stop.
func (a *API) auditHashOrProblem(
	w http.ResponseWriter,
	r *http.Request,
	value any,
) (string, bool) {
	hash, err := auditHash(value)
	if err != nil {
		a.logger.Error("compute audit hash", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码审计哈希")
		return "", false
	}
	return hash, true
}

func (a *API) writeMethodNotAllowed(
	w http.ResponseWriter,
	r *http.Request,
	allow string,
) {
	w.Header().Set("Allow", allow)
	a.writeProblem(w, r, http.StatusMethodNotAllowed, "请求方法不受支持")
}

type createListenerRequest struct {
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	HTTP2       bool   `json:"http2"`
}

type patchListenerRequest struct {
	BindAddress *string `json:"bind_address"`
	Port        *int    `json:"port"`
	Protocol    *string `json:"protocol"`
	HTTP2       *bool   `json:"http2"`
}

func (r patchListenerRequest) hasChanges() bool {
	return r.BindAddress != nil ||
		r.Port != nil ||
		r.Protocol != nil ||
		r.HTTP2 != nil
}
