package main

import wa "github.com/carbon-wolf/lykos/common"

// Estimate retained AgentInfo records and all their strings, including empty
// records. Counting encoded bytes alone underestimates large sparse lists.
func snapshotBytes(list []wa.AgentInfo) int64 {
	n := int64(64)
	for _, a := range list {
		n += int64(128 + len(a.ID) + len(a.Host) + len(a.User) + len(a.Arch) + len(a.Ver) + len(a.Integrity) + len(a.ElevationType))
	}
	return n
}

func (c *ctl) publishSnapshot(m wa.Msg) {
	if c.watchSnapshots {
		if c.agentGaps.Load() != 0 {
			return
		}
		size := snapshotBytes(m.List)
		if c.watchBytes.Add(size) <= defaultSubMaxBytes {
			select {
			case c.agCh <- wa.Msg{T: "agents", List: m.List}:
				return
			default:
			}
		}
		c.watchBytes.Add(-size)
		c.agentGaps.Add(1)
		// The consumer may have drained the queue between the failed send
		// and marking the gap. A wake-up must never look like a valid snapshot.
		select {
		case c.agCh <- wa.Msg{T: "watch_gap"}:
		default:
		}
		return
	}
	select {
	case c.agCh <- m:
		return
	default:
	}
	select {
	case <-c.agCh:
		c.agentGaps.Add(1)
	default:
	}
	select {
	case c.agCh <- m:
	default:
		c.agentGaps.Add(1)
	}
}

func (c *ctl) takeSnapshot(m wa.Msg) []wa.AgentInfo {
	if c.watchSnapshots {
		c.watchBytes.Add(-snapshotBytes(m.List))
		return m.List
	}
	return c.agentSnapshot()
}
