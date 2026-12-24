package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/0waf/0waf/internal/logd"
)

var eventArchiveQueryParams = map[string]bool{
	"site_id": true,
	"page":    true,
	"limit":   true,
}

type eventArchiveListResponse struct {
	Files   []logd.ArchiveFile `json:"files"`
	Page    int                `json:"page"`
	Limit   int                `json:"limit"`
	Total   int                `json:"total"`
	HasMore bool               `json:"has_more"`
}

type eventArchiveDownloadDetail struct {
	SiteID    string `json:"site_id"`
	Date      string `json:"date"`
	Filename  string `json:"filename"`
	SizeBytes int64  `json:"size_bytes"`
}

func (a *API) handleEventArchives(w http.ResponseWriter, r *http.Request) {
	query, err := parseEventArchiveQuery(r)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if a.events.archiveDir == "" {
		a.writeProblem(
			w,
			r,
			http.StatusServiceUnavailable,
			"事件归档目录未配置，无法列出归档文件",
		)
		return
	}
	page, err := logd.ListArchives(a.events.archiveDir, query)
	if err != nil {
		if errors.Is(err, logd.ErrInvalidArchiveQuery) {
			a.writeProblem(w, r, http.StatusBadRequest, "归档查询参数无效："+err.Error())
			return
		}
		a.logger.Error("list event archives", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取事件归档列表")
		return
	}
	a.writeJSON(w, http.StatusOK, eventArchiveListResponse{
		Files:   page.Files,
		Page:    page.Page,
		Limit:   page.Limit,
		Total:   page.Total,
		HasMore: page.HasMore,
	})
}

func (a *API) handleEventArchiveDownload(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		a.writeProblem(w, r, http.StatusBadRequest, "归档下载接口不接受查询参数")
		return
	}
	if a.events.archiveDir == "" {
		a.writeProblem(
			w,
			r,
			http.StatusServiceUnavailable,
			"事件归档目录未配置，无法下载归档文件",
		)
		return
	}
	siteID := r.PathValue("site_id")
	filename := r.PathValue("filename")
	file, meta, err := logd.OpenArchiveFile(a.events.archiveDir, siteID, filename)
	if err != nil {
		switch {
		case errors.Is(err, logd.ErrInvalidArchivePath):
			a.writeProblem(w, r, http.StatusBadRequest, "归档路径无效")
		case errors.Is(err, logd.ErrArchiveNotFound):
			a.writeProblem(w, r, http.StatusNotFound, "归档文件不存在")
		default:
			a.logger.Error(
				"open event archive",
				"error", err,
				"site_id", siteID,
				"filename", filename,
			)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法读取归档文件")
		}
		return
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		a.logger.Error("inspect event archive", "error", err, "filename", filename)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取归档文件")
		return
	}
	a.recordEventArchiveDownload(r, meta)

	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set(
		"Content-Disposition",
		`attachment; filename="`+meta.Filename+`"`,
	)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, meta.Filename, info.ModTime(), file)
}

func (a *API) recordEventArchiveDownload(r *http.Request, file logd.ArchiveFile) {
	a.writeExportAudit(
		r,
		"event_archive.download",
		"event_archive",
		file.SiteID,
		"encode event archive download audit detail",
		eventArchiveDownloadDetail{
			SiteID:    file.SiteID,
			Date:      file.Date,
			Filename:  file.Filename,
			SizeBytes: file.SizeBytes,
		},
	)
}

func parseEventArchiveQuery(r *http.Request) (logd.ArchiveQuery, error) {
	values, err := parseQueryValues(r.URL.RawQuery, eventArchiveQueryParams, false)
	if err != nil {
		return logd.ArchiveQuery{}, err
	}
	var query logd.ArchiveQuery
	if list, ok := values["site_id"]; ok {
		if list[0] == "" {
			return logd.ArchiveQuery{}, errors.New(`查询参数 "site_id" 不能为空`)
		}
		query.SiteID = list[0]
	}
	if list, ok := values["page"]; ok {
		page, err := parseArchivePage(list[0])
		if err != nil {
			return logd.ArchiveQuery{}, err
		}
		query.Page = page
	}
	if list, ok := values["limit"]; ok {
		limit, err := parseQueryLimit(list[0], logd.MaxArchivePageLimit)
		if err != nil {
			return logd.ArchiveQuery{}, err
		}
		query.Limit = limit
	}
	normalized, err := logd.NormalizeArchiveQuery(query)
	if err != nil {
		return logd.ArchiveQuery{}, fmt.Errorf("归档查询参数无效：%v", err)
	}
	return normalized, nil
}

func parseArchivePage(value string) (int, error) {
	if value == "" {
		return 0, errors.New("page 必须是大于等于 1 的整数")
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, errors.New("page 必须是大于等于 1 的整数")
		}
	}
	page, err := strconv.Atoi(value)
	if err != nil || page < 1 {
		return 0, errors.New("page 必须是大于等于 1 的整数")
	}
	return page, nil
}
