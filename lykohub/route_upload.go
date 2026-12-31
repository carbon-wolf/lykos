package main

// streamClass 区分 kindStream 路由的流方向/成帧类型：上传流的后续 fchunk/fend
// 只能命中仍在等待节点终态的上传路由，不得放开到下载、exec、shell 等其它流。
type streamClass uint8

const (
	streamNone streamClass = iota
	streamUpload
	streamDownload
	streamExec
)

func ctrlStreamClass(msgType string) streamClass {
	switch msgType {
	case "put", "tarput", "update_stage":
		return streamUpload
	case "get", "tar", "screenshot":
		return streamDownload
	case "exec", "update_apply":
		return streamExec
	default:
		return streamNone
	}
}

func isUploadFollowup(msgType string) bool {
	return msgType == "fchunk" || msgType == "fend"
}
