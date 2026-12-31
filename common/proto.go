package common

// 协议结构体：不带任何 struct tag（agent 二进制里不留 json:"..." 字段名）。
// 线上编码见 codec.go（紧凑二进制，字段用序号标识）。
// 控制端需要输出 JSON 时用自己的 DTO（见 agctl 的 jout.go）。

// JobStreamLimit is the retained prefix per stream. A job_data page carries
// at most one prefix in total before base64. Resume indicates another page.
const JobStreamLimit = 1 << 20
const MaxWSMessage = 2 << 20

type Msg struct {
	T          string
	Agent      string
	ID         string
	Cmd        string
	Path       string
	D          string
	E          string
	Msg        string
	Host       string
	User       string
	Arch       string
	Ver        string
	State      string
	Job        string
	Jobs       []JobInfo
	Entries    []Entry
	Size       int64
	Offset     int64
	Rate       int
	Code       int
	ModTime    int64
	TotOut     int64
	TotErr     int64
	OK         bool
	Dir        bool
	Resume     bool
	Recursive  bool
	Hash       bool
	SHA256     string
	Integrity  string
	AdminGroup bool
	ElevType   string
	Gzip       bool
	List       []AgentInfo
}

type AgentInfo struct {
	ID            string
	Host          string
	User          string
	Arch          string
	Ver           string
	Elevated      bool
	Integrity     string
	AdminGroup    bool
	ElevationType string
	Since         int64
}

type JobInfo struct {
	Job       string
	Cmd       string
	State     string
	Exit      int
	Started   int64
	ElapsedMs int64
	OutBytes  int64
	ErrBytes  int64
}

type Entry struct {
	Name  string
	Dir   bool
	Size  int64
	MTime int64
}
