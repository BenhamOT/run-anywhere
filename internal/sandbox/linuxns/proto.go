package linuxns

// The control protocol between the host process and the sandbox's init.
//
// One socketpair carries everything: the host asks init to run commands, to
// dial a port inside, and to freeze or thaw the box; init asks the host to
// dial out on its behalf. Both directions send requests, so a frame names
// its Kind as well as its Op, and a response is matched to the request with
// the same ID travelling the other way.
//
// File descriptors ride along with the frames (SCM_RIGHTS): a command's
// stdout and stderr go in with the exec request, and a dialled socket comes
// back with the response. That is what lets a sandbox with no network of its
// own still talk to an approved host — it never gets an address or a route,
// only a socket the host already decided to open.

const (
	// opConfig hands init the root it should build. It is the first frame
	// on the connection and init answers only once the sandbox root is
	// mounted and it has pivoted into it.
	opConfig = "config"
	// opExec runs a command. Two fds (stdout, stderr) ride with the
	// request; the response carries the exit status, and arrives when the
	// foreground command exits — never when its output stops.
	opExec = "exec"
	// opKill signals an in-flight exec's whole process group.
	opKill = "kill"
	// opDialIn opens a connection to a port inside the sandbox and passes
	// the socket back: this is what a forwarded port is tunnelled through.
	opDialIn = "dial-in"
	// opDialOut is init asking the host to connect to a host:port on its
	// behalf. The host checks the name against the approved policy first,
	// which is where every egress decision is made.
	opDialOut = "dial-out"
	// opFreeze and opThaw stop and restart every process in the sandbox.
	// Init itself keeps running, so the control connection survives a
	// pause and there is nothing to rebuild on resume.
	opFreeze = "freeze"
	opThaw   = "thaw"
	// opPing checks that init is alive and answering.
	opPing = "ping"
)

const (
	kindRequest  = "req"
	kindResponse = "resp"
)

// frame is one protocol message. Payload fields are pointers so an
// unrelated op never carries an empty struct that reads as meaningful.
type frame struct {
	ID   uint64 `json:"id"`
	Kind string `json:"kind"`
	Op   string `json:"op,omitempty"`
	// Err is set on a response and describes why the op failed. It is a
	// plain string because it crosses a process boundary; the receiving
	// side wraps it back into an error.
	Err string `json:"err,omitempty"`

	Config *configReq `json:"config,omitempty"`
	Exec   *execReq   `json:"exec,omitempty"`
	Kill   *killReq   `json:"kill,omitempty"`
	Dial   *dialReq   `json:"dial,omitempty"`
	// Exit is the command's status on an exec response.
	Exit int `json:"exit,omitempty"`
}

// configReq describes the root init should build. It is a *layout*, never a
// policy: every path in it was chosen by the host from the approved spec,
// and init has no way to widen what it is given.
type configReq struct {
	Hostname string `json:"hostname"`
	// LowerDir, UpperDir and WorkDir make the overlay whose upper layer is
	// this instance's own writable disk. LowerDir alone (with no UpperDir)
	// means "use this tree directly, read-write" — the one-time base
	// preparation runs that way, because it is building the lower layer.
	LowerDir string `json:"lower_dir"`
	UpperDir string `json:"upper_dir,omitempty"`
	WorkDir  string `json:"work_dir,omitempty"`
	// MergedDir is the empty host directory the assembled root is mounted
	// on and pivoted into. It stays empty as far as the host is concerned:
	// the mount lives in the sandbox's own mount namespace and dies with it.
	MergedDir string `json:"merged_dir"`
	// AppDir is the host directory bound at /app: the approved repo dir or
	// the session's scratch workspace.
	AppDir string `json:"app_dir"`
	// Mounts are the spec's extra data mounts, host path to guest path.
	Mounts []mountReq `json:"mounts,omitempty"`
	// ProxyPort and SocksPort are the loopback ports init serves the
	// egress proxies on inside the sandbox. Zero disables that proxy.
	ProxyPort int `json:"proxy_port,omitempty"`
	SocksPort int `json:"socks_port,omitempty"`
}

type mountReq struct {
	HostPath  string `json:"host_path"`
	GuestPath string `json:"guest_path"`
}

// execReq is one command to run. Script is shell text; Env is the literal
// environment (secret values live here, never in the script), so nothing
// secret ever reaches a command line — not the host's, not the sandbox's.
type execReq struct {
	Script string   `json:"script"`
	Env    []string `json:"env,omitempty"`
	Dir    string   `json:"dir,omitempty"`
}

type killReq struct {
	// Target is the ID of the exec request to kill.
	Target uint64 `json:"target"`
	Signal int    `json:"signal"`
}

// dialReq is either "connect to this port inside" (opDialIn, Port only) or
// "connect to this host for me" (opDialOut).
type dialReq struct {
	Host string `json:"host,omitempty"`
	Port int    `json:"port"`
}
