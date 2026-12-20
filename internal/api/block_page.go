package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/store"
)

const maxBlockPageRequestBytes = blockpage.MaxRequestBytes

func (a *API) loadBlockPageConfigState(
	ctx context.Context,
) (blockpage.Document, string, error) {
	record, err := a.store.GetBlockPageConfig(ctx)
	if errors.Is(err, store.ErrNotFound) {
		doc := blockpage.Default()
		canonical, err := doc.CanonicalJSON()
		if err != nil {
			return blockpage.Document{}, "", fmt.Errorf(
				"canonical default block page config: %w", err,
			)
		}
		sum := sha256.Sum256(canonical)
		return doc, hex.EncodeToString(sum[:]), nil
	}
	if err != nil {
		return blockpage.Document{}, "", err
	}
	doc, err := blockpage.Parse([]byte(record.ConfigJSON))
	if err != nil {
		return blockpage.Document{}, "", fmt.Errorf(
			"stored block page config is invalid: %w", err,
		)
	}
	actual, err := doc.SHA256()
	if err != nil {
		return blockpage.Document{}, "", err
	}
	if !strings.EqualFold(actual, record.SHA256) {
		return blockpage.Document{}, "", errors.New(
			"stored block page config does not match its sha256",
		)
	}
	return doc, record.SHA256, nil
}

func blockPageAuditPagesDetail(doc blockpage.Document) map[string]any {
	detail := make(map[string]any, len(doc.Pages))
	for scene, page := range doc.Pages {
		detail[scene] = map[string]any{
			"bytes":  len(page.HTML),
			"sha256": sha256Hex([]byte(page.HTML)),
		}
	}
	return detail
}

func (a *API) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		doc, sha, err := a.loadBlockPageConfigState(r.Context())
		if err != nil {
			a.logger.Error("load block page config", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载拦截页面配置")
			return
		}
		w.Header().Set("ETag", siteConfigETag(sha))
		a.writeJSON(w, http.StatusOK, doc)
	case http.MethodPut:
		a.updateBlockPage(w, r)
	}
}

func (a *API) updateBlockPage(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "block_page.update", "block_page", "global")
	data, ok := a.readJSONBodyBytes(w, r, maxBlockPageRequestBytes)
	if !ok {
		return
	}
	doc, err := blockpage.Parse(data)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "拦截页面配置无效："+err.Error())
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	state, ok := a.loadActiveStateOrWriteError(w, r)
	if !ok {
		return
	}
	currentCanonical, err := state.blockPage.CanonicalJSON()
	if err != nil {
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码当前拦截页面配置")
		return
	}
	currentSHA := sha256Hex(currentCanonical)
	currentETag := siteConfigETag(currentSHA)
	expected, present, err := parseIfMatchETag(r.Header.Get("If-Match"))
	if err != nil {
		w.Header().Set("ETag", currentETag)
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !present {
		w.Header().Set("ETag", currentETag)
		a.writeProblem(
			w,
			r,
			http.StatusPreconditionRequired,
			"缺少 If-Match 强 ETag 请求头",
		)
		return
	}
	if expected != currentETag {
		setAuditErrorCode(r, auditErrPreconditionFailed)
		w.Header().Set("ETag", currentETag)
		a.writeProblem(
			w,
			r,
			http.StatusPreconditionFailed,
			"内容已被其他操作更新，请重新加载后再试",
		)
		return
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "拦截页面配置无效："+err.Error())
		return
	}
	nextSHA := sha256Hex(canonical)
	candidate := state.copy()
	candidate.blockPage = doc

	if err := a.applyStateAndCommit(
		r.Context(),
		applyTrigger{kind: store.TriggerKindBlockPage},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			_, err := a.store.SaveBlockPageConfig(
				ctx,
				string(canonical),
				nextSHA,
				a.utcNowNano(),
				&record,
			)
			return err
		},
	); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}

	setAuditHashes(r, currentSHA, nextSHA)
	setAuditDetailField(r, "enabled", doc.Enabled)
	setAuditDetailField(r, "pages", blockPageAuditPagesDetail(doc))
	w.Header().Set("ETag", siteConfigETag(nextSHA))
	a.writeJSON(w, http.StatusOK, doc)
}
