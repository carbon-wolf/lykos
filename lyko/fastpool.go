package main

import (
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// fastPool 缓存每台 agent 已建立好的 UDP 直连/UDP 中继通道（最多 4 条，对应 4 路并行小文件传输）。
// 已空闲的通道可直接发 Cmd:"file" 复用，免去每次 3~8 秒的密钥交换、STUN 与打洞过程。
const (
	maxLinksPerAgent = 8
	linkIdleTTL      = 55 * time.Second
)

type fastLink struct {
	p       *wa.P2P
	agentID string
	id      string
	ch      chan wa.Msg
	mode    string // direct | udp-relay
	busy    bool
	tracked bool
	lastUse time.Time
	once    sync.Once
}

type fastPool struct {
	c     *ctl
	mu    sync.Mutex
	links map[string][]*fastLink
	stop  chan struct{}
}

func (c *ctl) getPool() *fastPool {
	c.poolOnce.Do(func() {
		p := &fastPool{c: c, links: map[string][]*fastLink{}, stop: c.doneCh}
		c.linkPool = p
		go p.janitor()
	})
	return c.linkPool
}

func (p *fastPool) janitor() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			p.mu.Lock()
			var expired []*fastLink
			for aid, ls := range p.links {
				keep := ls[:0]
				for _, l := range ls {
					if !l.busy && now.Sub(l.lastUse) > linkIdleTTL {
						expired = append(expired, l)
					} else {
						keep = append(keep, l)
					}
				}
				p.links[aid] = keep
			}
			p.mu.Unlock()
			for _, l := range expired {
				l.close(p.c)
			}
		}
	}
}

// lease 尝试借出一条空闲且健康的通道；没有则返回 nil（调用方新建）。
func (p *fastPool) lease(agentID string) *fastLink {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, l := range p.links[agentID] {
		if !l.busy && now.Sub(l.lastUse) <= linkIdleTTL {
			l.busy = true
			l.lastUse = now
			return l
		}
	}
	return nil
}

// adopt 把刚建好并跑通首个文件的通道放入池（当前调用方继续持有使用权）。
// 若池已满，则标记为临时通道，本次用完即销毁，不累积连接。
func (p *fastPool) adopt(l *fastLink) {
	p.mu.Lock()
	defer p.mu.Unlock()
	l.busy = true
	l.lastUse = time.Now()
	if len(p.links[l.agentID]) < maxLinksPerAgent {
		l.tracked = true
		p.links[l.agentID] = append(p.links[l.agentID], l)
	} else {
		l.tracked = false
	}
}

// release 归还借用：健康则放回池中空闲，临时通道直接关闭。
func (p *fastPool) release(l *fastLink) {
	p.mu.Lock()
	if l.tracked {
		l.busy = false
		l.lastUse = time.Now()
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	l.close(p.c)
}

// drop 将坏掉的通道移出池并立即关闭。
func (p *fastPool) drop(l *fastLink) {
	p.mu.Lock()
	if l.tracked {
		ls := p.links[l.agentID]
		for i, x := range ls {
			if x == l {
				p.links[l.agentID] = append(ls[:i], ls[i+1:]...)
				break
			}
		}
	}
	p.mu.Unlock()
	l.close(p.c)
}

func (l *fastLink) close(c *ctl) {
	l.once.Do(func() {
		c.send(&wa.Msg{T: "p2p", Agent: l.agentID, ID: l.id, Cmd: "stop"})
		c.unsubscribe(l.id)
		l.p.Close()
	})
}
