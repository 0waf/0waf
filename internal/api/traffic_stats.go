package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/traffic"
)

var trafficStatsQueryParams = map[string]bool{
	"from":   true,
	"to":     true,
	"bucket": true,
}

type trafficStatsResponse struct {
	From          string                       `json:"from"`
	To            string                       `json:"to"`
	Bucket        string                       `json:"bucket"`
	MetricSource  string                       `json:"metric_source"`
	Notice        string                       `json:"notice"`
	TotalRequests int64                        `json:"total_requests"`
	Blocked       int64                        `json:"blocked"`
	Observed      int64                        `json:"observed"`
	Allowed       int64                        `json:"allowed"`
	Samples       int64                        `json:"samples"`
	Previous      trafficStatsPreviousResponse `json:"previous"`
	Sampler       trafficSamplerResponse       `json:"sampler"`
	Buckets       []trafficStatsBucketResponse `json:"buckets"`
}

type trafficStatsPreviousResponse struct {
	From          string `json:"from"`
	To            string `json:"to"`
	TotalRequests int64  `json:"total_requests"`
	Blocked       int64  `json:"blocked"`
	Observed      int64  `json:"observed"`
	Allowed       int64  `json:"allowed"`
	Samples       int64  `json:"samples"`
}

type trafficSamplerResponse struct {
	Status              string `json:"status"`
	IntervalSeconds     int64  `json:"interval_seconds"`
	RetentionSeconds    int64  `json:"retention_seconds"`
	FirstSuccessAt      string `json:"first_success_at"`
	LastSampleAt        string `json:"last_sample_at"`
	LastSuccessAt       string `json:"last_success_at"`
	LastError           string `json:"last_error"`
	ConsecutiveFailures int64  `json:"consecutive_failures"`
}

type trafficStatsBucketResponse struct {
	Start    string `json:"start"`
	Requests int64  `json:"requests"`
	Blocked  int64  `json:"blocked"`
	Observed int64  `json:"observed"`
	Allowed  int64  `json:"allowed"`
	Samples  int64  `json:"samples"`
}

func (a *API) handleTrafficStats(w http.ResponseWriter, r *http.Request) {
	query, err := parseTrafficStatsQuery(r)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	normalized, err := traffic.NormalizeStatsQuery(query, a.now())
	if err != nil {
		if errors.Is(err, traffic.ErrInvalidQuery) {
			a.writeProblem(w, r, http.StatusBadRequest, err.Error())
			return
		}
		a.writeProblem(w, r, http.StatusBadRequest, "流量统计查询参数无效")
		return
	}
	response, err := a.queryTrafficStats(r, normalized)
	if err != nil {
		a.logger.Error("query traffic stats", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取流量采样统计")
		return
	}
	a.writeJSON(w, http.StatusOK, response)
}

func parseTrafficStatsQuery(r *http.Request) (traffic.StatsQuery, error) {
	values, err := parseQueryValues(r.URL.RawQuery, trafficStatsQueryParams, true)
	if err != nil {
		return traffic.StatsQuery{}, err
	}
	from, to, err := parseQueryTimeRange(values)
	if err != nil {
		return traffic.StatsQuery{}, err
	}
	query := traffic.StatsQuery{
		From: from,
		To:   to,
	}
	if value, ok := values["bucket"]; ok {
		query.Bucket = value[0]
	}
	return query, nil
}

func (a *API) queryTrafficStats(
	r *http.Request,
	query traffic.StatsQuery,
) (trafficStatsResponse, error) {
	ctx := r.Context()
	bucketSeconds, err := traffic.BucketSeconds(query.Bucket)
	if err != nil {
		return trafficStatsResponse{}, err
	}
	minuteFrom, minuteTo := traffic.MinuteRange(query.From, query.To)
	rows, err := a.store.QueryTrafficBuckets(ctx, minuteFrom, minuteTo, bucketSeconds)
	if err != nil {
		return trafficStatsResponse{}, err
	}
	buckets, totalRequests, blocked, observed, allowed, samples := traffic.FillBuckets(query, rows)
	previousFrom, previousTo := traffic.PreviousWindow(query)
	previousMinuteFrom, previousMinuteTo := traffic.MinuteRange(previousFrom, previousTo)
	previousSum, err := a.store.SumTrafficRange(ctx, previousMinuteFrom, previousMinuteTo)
	if err != nil {
		return trafficStatsResponse{}, err
	}
	state, err := a.store.GetTrafficSamplerState(ctx)
	if errors.Is(err, store.ErrNotFound) {
		state = store.TrafficSamplerState{}
	} else if err != nil {
		return trafficStatsResponse{}, err
	}
	samplerStatus := trafficSamplerStatus(state, a.now().UTC(), a.traffic.sampleInterval)
	response := trafficStatsResponse{
		From:          query.From.UTC().Format(time.RFC3339Nano),
		To:            query.To.UTC().Format(time.RFC3339Nano),
		Bucket:        query.Bucket,
		MetricSource:  traffic.MetricSource,
		Notice:        traffic.Notice,
		TotalRequests: totalRequests,
		Blocked:       blocked,
		Observed:      observed,
		Allowed:       allowed,
		Samples:       samples,
		Previous: trafficStatsPreviousResponse{
			From:          previousFrom.UTC().Format(time.RFC3339Nano),
			To:            previousTo.UTC().Format(time.RFC3339Nano),
			TotalRequests: previousSum.Requests,
			Blocked:       previousSum.Blocked,
			Observed:      previousSum.Observed,
			Allowed:       previousSum.Allowed,
			Samples:       previousSum.Samples,
		},
		Sampler: trafficSamplerResponse{
			Status:              samplerStatus,
			IntervalSeconds:     intervalSeconds(a.traffic.sampleInterval),
			RetentionSeconds:    intervalSeconds(a.traffic.retention),
			FirstSuccessAt:      normalizeResponseTime(state.FirstSuccessAt),
			LastSampleAt:        normalizeResponseTime(state.LastSampleAt),
			LastSuccessAt:       normalizeResponseTime(state.LastSuccessAt),
			LastError:           state.LastError,
			ConsecutiveFailures: state.ConsecutiveFailures,
		},
		Buckets: make([]trafficStatsBucketResponse, 0, len(buckets)),
	}
	for _, bucket := range buckets {
		response.Buckets = append(response.Buckets, trafficStatsBucketResponse{
			Start:    bucket.Start.UTC().Format(time.RFC3339),
			Requests: bucket.Requests,
			Blocked:  bucket.Blocked,
			Observed: bucket.Observed,
			Allowed:  bucket.Allowed,
			Samples:  bucket.Samples,
		})
	}
	return response, nil
}

func trafficSamplerStatus(
	state store.TrafficSamplerState,
	now time.Time,
	interval time.Duration,
) string {
	if state.LastSuccessAt == "" {
		if state.LastError != "" || state.ConsecutiveFailures > 0 {
			return "degraded"
		}
		return "starting"
	}
	if state.LastError != "" || state.ConsecutiveFailures > 0 {
		return "degraded"
	}
	lastSuccess, err := time.Parse(time.RFC3339Nano, state.LastSuccessAt)
	if err != nil {
		return "degraded"
	}
	staleAfter := 3 * interval
	if staleAfter < time.Minute {
		staleAfter = time.Minute
	}
	if now.Sub(lastSuccess) > staleAfter {
		return "degraded"
	}
	return "ok"
}

func intervalSeconds(duration time.Duration) int64 {
	seconds := int64(duration / time.Second)
	if seconds <= 0 && duration > 0 {
		return 1
	}
	return seconds
}

func normalizeResponseTime(value string) string {
	if value == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}
