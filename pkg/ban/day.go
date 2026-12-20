package ban

import "time"

// DayOffsetSeconds is the fixed UTC+8 offset for Asia/Shanghai natural-day
// reset semantics. Asia/Shanghai has no daylight-saving transitions.
const DayOffsetSeconds = 8 * 60 * 60

var shanghaiFixedZone = time.FixedZone("Asia/Shanghai", DayOffsetSeconds)

// DayKey returns the local natural-day key (YYYY-MM-DD) for now.
func DayKey(now time.Time) string {
	return now.In(shanghaiFixedZone).Format("2006-01-02")
}

// DayKeyFromUnix converts a Unix timestamp in seconds to the local day key.
func DayKeyFromUnix(seconds int64) string {
	return DayKey(time.Unix(seconds, 0))
}

// DayKeyFromUnixDays converts an integer day index (seconds+offset)/86400 to
// the canonical day key. This matches the data-plane calculation.
func DayKeyFromUnixDays(dayIndex int64) string {
	return time.Unix(dayIndex*86400-DayOffsetSeconds, 0).In(shanghaiFixedZone).Format("2006-01-02")
}
