package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// errRelayTicketSend 表示 relay 信令已投递给节点，但把 side=1 票据回送控制端失败；
// 审计需与“未转发/路由拒绝”区分。
var errRelayTicketSend = errors.New("relay ticket delivery failed")

// loadRelaySecret 解析 -relay-secret / LYKOHUB_RELAY_SECRET：
// 空则生成 32 字节随机密钥，否则要求十六进制且至少 16 字节。
func loadRelaySecret(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		return b, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("relay-secret must be hex encoded")
	}
	if len(b) < 16 {
		return nil, errors.New("relay-secret must decode to at least 16 bytes")
	}
	return b, nil
}

// auditRelayTicketFailure 记录 relay 信令已投递节点、但 side=1 票据回送控制端失败的审计事件。
// 该事件与 route_reject（未转发/拒绝）区分，避免误判为 relay 未送达节点。
func (h *hub) auditRelayTicketFailure(role string, p *peer, m *wa.Msg, errMsg string) {
	h.audit.Log(hubAuditEntry{
		Event: "relay_ticket_failed", Role: role, Actor: p.keyLabel,
		ClientIP: p.clientIP, Agent: m.Agent, Action: m.T, ReqID: m.ID,
		Summary: auditSummaryForMsg(m), Reason: errMsg,
	})
}

// issueRelayTickets 为一次 p2p relay 信令签发 side=1（控制端）与 side=2（节点）票据。
// 票据绑定 16 字节 room 与对应 side，有效期为 now + RelayTicketTTL。
func (h *hub) issueRelayTickets(room string, now time.Time) (ctrlTicket, agentTicket string, err error) {
	if len(room) != 16 {
		return "", "", errors.New("bad relay room")
	}
	if len(h.relaySecret) < 16 {
		return "", "", errors.New("relay tickets unavailable")
	}
	exp := now.Add(wa.RelayTicketTTL)
	ctrlTicket = wa.SignRelayTicket(h.relaySecret, []byte(room), 1, exp)
	agentTicket = wa.SignRelayTicket(h.relaySecret, []byte(room), 2, exp)
	if ctrlTicket == "" || agentTicket == "" {
		return "", "", errors.New("relay tickets unavailable")
	}
	return ctrlTicket, agentTicket, nil
}
