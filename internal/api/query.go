package api

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// extendQueryParams copies base and adds each extra key as allowed. It keeps
// the caller's base map untouched.
func extendQueryParams(base map[string]bool, extra ...string) map[string]bool {
	params := make(map[string]bool, len(base)+len(extra))
	for key, allowed := range base {
		params[key] = allowed
	}
	for _, key := range extra {
		params[key] = true
	}
	return params
}

func validateQueryValues(
	values url.Values,
	allowed map[string]bool,
	rejectEmpty bool,
) error {
	for key, list := range values {
		if !allowed[key] {
			return fmt.Errorf("未知查询参数 %q", key)
		}
		if len(list) != 1 {
			return fmt.Errorf(
				"查询参数 %q 必须且只能出现一次", key,
			)
		}
		if rejectEmpty && list[0] == "" {
			return fmt.Errorf(
				"查询参数 %q 不能为空", key,
			)
		}
	}
	return nil
}

// parseQueryValues parses and validates a raw query string in one step.
func parseQueryValues(
	rawQuery string,
	allowed map[string]bool,
	rejectEmpty bool,
) (url.Values, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("查询字符串格式无效")
	}
	if err := validateQueryValues(values, allowed, rejectEmpty); err != nil {
		return nil, err
	}
	return values, nil
}

// parseQueryTimeRange parses the optional from/to query parameters.
func parseQueryTimeRange(values url.Values) (time.Time, time.Time, error) {
	var from, to time.Time
	if value, ok := values["from"]; ok {
		ts, err := parseQueryTime(value[0])
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("from 参数无效：%v", err)
		}
		from = ts
	}
	if value, ok := values["to"]; ok {
		ts, err := parseQueryTime(value[0])
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("to 参数无效：%v", err)
		}
		to = ts
	}
	return from, to, nil
}

func parseQueryLimit(value string, maxLimit int) (int, error) {
	errText := fmt.Sprintf("limit 必须是 1 到 %d 之间的整数", maxLimit)
	if value == "" || strings.IndexFunc(value, func(r rune) bool {
		return r < '0' || r > '9'
	}) >= 0 {
		return 0, errors.New(errText)
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit < 1 || limit > maxLimit {
		return 0, errors.New(errText)
	}
	return limit, nil
}

// parseQueryTime parses an RFC3339 query timestamp and normalizes it to UTC;
// all event/audit queries compare absolute instants.
func parseQueryTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, errors.New("必须是 RFC3339 时间戳")
	}
	ts, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || ts.IsZero() {
		return time.Time{}, errors.New("必须是 RFC3339 时间戳")
	}
	return ts.UTC(), nil
}
