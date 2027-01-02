package main

import (
	"fmt"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// runP2PDiag 在指定 agent 与本机之间做一次诊断性打洞，打印两端收到的包数、来源地址与候选。
func runP2PDiag(o *options, jsonOut bool) int {
	c := mustDial(o, jsonOut)
	agentID := pickAgent(c, o, jsonOut)
	p, err := wa.NewP2P(true, relayServerAddr())
	if err != nil {
		failOut(jsonOut, exitFailed, err.Error(), agentID)
	}
	defer p.Close()
	localCands := p.Cands(relayServerAddr())
	id := c.nextRequestID("pd")
	inbox, subErr := c.openStream(id, agentID, "p2p")
	if subErr != nil {
		failOut(jsonOut, exitFailed, subErr.Error(), agentID)
	}
	defer inbox.release()
	subCh := inbox.frames
	m1, herr := p.StartHandshake()
	if herr != nil {
		failOut(jsonOut, exitFailed, herr.Error(), agentID)
	}
	if serr := c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "diag", D: string(m1), E: string(wa.EncodeCands(localCands))}); serr != nil {
		failOut(jsonOut, exitFailed, serr.Error(), agentID)
	}

	var peerCands []wa.P2PCand
	derived := false
	punchDone := make(chan error, 1)
	started := false
	out := struct {
		OK         bool   `json:"ok"`
		Agent      string `json:"agent"`
		LocalCands string `json:"localCands"`
		PeerCands  string `json:"peerCands"`
		LocalDiag  string `json:"localDiag"`
		RemoteDiag string `json:"remoteDiag"`
		PunchOK    bool   `json:"punchOk"`
		Error      string `json:"error,omitempty"`
	}{Agent: agentID}

	hard := time.NewTimer(15 * time.Second)
	defer hard.Stop()
	for {
		select {
		case <-hard.C:
			out.Error = "diag timeout"
			goto done
		case <-c.doneCh:
			out.Error = "connection closed"
			goto done
		case m := <-subCh:
			if m.T == "err" {
				out.Error = m.Msg
				goto done
			}

			if m.T == "agents" {
				// routeMsg already applied this notification in receive order.
				continue
			}
			if m.T != "p2p" || m.ID != id {
				continue
			}
			switch m.Cmd {
			case "ack":
				if derived {
					break
				}
				if _, e := p.HandshakeStep([]byte(m.D)); e == nil {
					derived = true
				} else {
					out.Error = "handshake: " + e.Error()
					goto done
				}
			case "diag_cand":
				peerCands = wa.DecodeCands([]byte(m.D))
			case "diag":
				out.RemoteDiag = m.D
			}
			if derived && len(peerCands) > 0 && !started {
				started = true
				go func() {
					_, e := p.Punch(peerCands, 5*time.Second)
					punchDone <- e
				}()
			}
		case pe := <-punchDone:
			if started {
				out.PunchOK = pe == nil
				punchDone = nil // 只收一次
				rx, valid, src := p.DiagStats()
				out.LocalCands = fmt.Sprintf("%v", localCands)
				out.PeerCands = fmt.Sprintf("%v", peerCands)
				out.LocalDiag = fmt.Sprintf("peer=%s rx=%d valid=%d src=%v err=%v", p.PeerAddr(), rx, valid, src, pe)
			}
			if out.RemoteDiag != "" && out.LocalDiag != "" {
				break
			}
		}
		if out.RemoteDiag != "" && out.LocalDiag != "" {
			break
		}
		// 15 秒硬超时，避免后台无限等待
		_ = time.Second
	}

done:
	c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "stop"})
	if jsonOut {
		emit(out)
	} else {
		fmt.Printf("本地候选: %s\n本地诊断: %s\n对端诊断: %s\n打洞成功: %v\n", out.LocalCands, out.LocalDiag, out.RemoteDiag, out.PunchOK)
	}
	return exitOK
}
