package id

import "time"

var nowUnixMilli = func() int64 {
	return time.Now().UnixMilli()
}
