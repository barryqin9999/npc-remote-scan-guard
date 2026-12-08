package client

import (
	"bytes"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	guardBanName         = "Local\\NpcGuardBanSnapshot"
	guardConnName        = "Local\\NpcGuardConnSlots"
	guardSDDL            = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	guardBanMagic        = 0x4E504742
	guardConnMagic       = 0x4E504743
	guardSchemaVersion   = 1
	guardBanMMFSize      = 256 * 1024
	guardConnMMFSize     = 8388672
	guardSlotsPerPort    = 2
	guardSlotSize        = 64
	guardWhitelistOffset = 64
	guardBanOffset       = 12352
	guardMaxWhitelist    = 512
	guardMaxBans         = 7680
	guardEnforce         = 1 << 0
	guardRevoked         = 1 << 1
	guardEmpty           = 0
	guardOpen            = 1
	guardClosed          = 2
	guardOpenRetry       = 2 * time.Second
)

// These layouts are shared with contracts/mmf_contract.h.
type BanSnapshotHeader struct {
	Magic           uint32
	SchemaVersion   uint16
	Flags           uint16
	SeqLock         uint64
	PublishQPC      uint64
	LeaseQPC        uint64
	QPCFreq         uint64
	WhitelistCount  uint32
	BanCount        uint32
	WhitelistOffset uint32
	BanOffset       uint32
	Reserved        uint64
}

type WhitelistEntry struct {
	AddrFamily uint8
	PrefixLen  uint8
	Reserved1  uint16
	Reserved2  uint32
	IP         [16]byte
}

type BanEntry struct {
	AddrFamily uint8
	Reserved   [7]byte
	IP         [16]byte
	ExpireQPC  uint64
}

type ConnSlotsHeader struct {
	Magic                uint32
	SchemaVersion        uint16
	SlotsPerPort         uint16
	SlotSize             uint32
	WriterPID            uint32
	QPCFreq              uint64
	StartQPC             uint64
	BlockedTotal         uint64
	AllowedTotal         uint64
	ActiveProtectedConns uint32
	PeakProtectedConns   uint32
	ActiveDelaySlots     uint32
	DelaySlotOverflows   uint32
}

type ConnSlot struct {
	SeqLock        uint64
	ConnGeneration uint64
	StartQPC       uint64
	EndQPC         uint64
	VisitorIP      [16]byte
	AddrFamily     uint8
	State          uint8
	TargetPort     uint16
	Reserved0      uint32
	Reserved1      uint64
}

type guardBanMapping struct {
	header    BanSnapshotHeader
	whitelist [guardMaxWhitelist]WhitelistEntry
	bans      [guardMaxBans]BanEntry
	_         [guardBanMMFSize - guardBanOffset - guardMaxBans*32]byte
}

type guardConnMapping struct {
	header ConnSlotsHeader
	slots  [1 << 16][guardSlotsPerPort]ConnSlot
}

type guardIP struct {
	family uint8
	bytes  [16]byte
}

type guardLink struct {
	targetPort uint16
	visitor    guardIP
}

type guardConnection struct {
	generation uint64
	slot       *ConnSlot
	sourcePort uint16
}

type guardBanView struct {
	mapping *guardBanMapping
	readers int32
}

var (
	guardKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	guardCreateFileMapping = guardKernel32.NewProc("CreateFileMappingW")
	guardOpenFileMapping   = guardKernel32.NewProc("OpenFileMappingW")
	guardQueryCounter      = guardKernel32.NewProc("QueryPerformanceCounter")
	guardQueryFrequency    = guardKernel32.NewProc("QueryPerformanceFrequency")

	guardFrequency uint64
	guardPorts     map[uint16]struct{}
	guardLocalIPs  map[guardIP]struct{}
	guardDelayMin  int64
	guardDelayMax  int64
	guardDelayCap  uint32
	guardConnSlots *guardConnMapping
	guardSnapshot  unsafe.Pointer // *guardBanView
	guardWake      = make(chan struct{}, 1)

	guardGeneration uint64
	guardSlotLocks  [256]sync.Mutex // The two slots for a port share one writer lock.
)

func init() {
	guardVerifyLayout()
	if ok, _, _ := guardQueryFrequency.Call(uintptr(unsafe.Pointer(&guardFrequency))); ok == 0 || guardFrequency == 0 {
		return
	}

	guardPorts = make(map[uint16]struct{})
	for _, text := range strings.Split(os.Getenv("NPC_GUARD_PROTECTED_PORTS"), ",") {
		if port, err := strconv.ParseUint(strings.TrimSpace(text), 10, 16); err == nil && port != 0 {
			guardPorts[uint16(port)] = struct{}{}
		}
	}
	if len(guardPorts) == 0 {
		guardPorts[3389] = struct{}{}
	}

	guardLocalIPs = make(map[guardIP]struct{})
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			switch addr := addr.(type) {
			case *net.IPNet:
				guardLocalIPs[guardNormalizeIP(addr.IP)] = struct{}{}
			case *net.IPAddr:
				guardLocalIPs[guardNormalizeIP(addr.IP)] = struct{}{}
			}
		}
	}

	guardDelayMin, guardDelayMax, guardDelayCap = guardDelaySettings()
	suffix := os.Getenv("NPC_GUARD_MMF_SUFFIX")
	guardConnSlots = guardCreateConnSlots(suffix)
	if banName, err := windows.UTF16PtrFromString(guardBanName + suffix); err == nil {
		if raw, _, _ := guardOpenFileMapping.Call(windows.FILE_MAP_READ, 0, uintptr(unsafe.Pointer(banName))); raw != 0 {
			handle := windows.Handle(raw)
			mapping := (*guardBanMapping)(guardMapView(handle, windows.FILE_MAP_READ, guardBanMMFSize))
			windows.CloseHandle(handle)
			if mapping != nil {
				atomic.StorePointer(&guardSnapshot, unsafe.Pointer(&guardBanView{mapping: mapping}))
			}
		}
		go guardWatchSnapshot(banName)
	}
}

func guardVerifyLayout() {
	var b BanSnapshotHeader
	var w WhitelistEntry
	var e BanEntry
	var h ConnSlotsHeader
	var s ConnSlot
	var bans guardBanMapping
	var conns guardConnMapping

	// Each row follows the C field order, with sizeof first.
	if [13]uintptr{unsafe.Sizeof(b), unsafe.Offsetof(b.Magic), unsafe.Offsetof(b.SchemaVersion),
		unsafe.Offsetof(b.Flags), unsafe.Offsetof(b.SeqLock), unsafe.Offsetof(b.PublishQPC),
		unsafe.Offsetof(b.LeaseQPC), unsafe.Offsetof(b.QPCFreq), unsafe.Offsetof(b.WhitelistCount),
		unsafe.Offsetof(b.BanCount), unsafe.Offsetof(b.WhitelistOffset), unsafe.Offsetof(b.BanOffset),
		unsafe.Offsetof(b.Reserved)} != [13]uintptr{64, 0, 4, 6, 8, 16, 24, 32, 40, 44, 48, 52, 56} {
		panic("NPC Guard BanSnapshotHeader layout mismatch")
	}
	if [6]uintptr{unsafe.Sizeof(w), unsafe.Offsetof(w.AddrFamily), unsafe.Offsetof(w.PrefixLen),
		unsafe.Offsetof(w.Reserved1), unsafe.Offsetof(w.Reserved2), unsafe.Offsetof(w.IP)} !=
		[6]uintptr{24, 0, 1, 2, 4, 8} {
		panic("NPC Guard WhitelistEntry layout mismatch")
	}
	if [5]uintptr{unsafe.Sizeof(e), unsafe.Offsetof(e.AddrFamily), unsafe.Offsetof(e.Reserved),
		unsafe.Offsetof(e.IP), unsafe.Offsetof(e.ExpireQPC)} != [5]uintptr{32, 0, 1, 8, 24} {
		panic("NPC Guard BanEntry layout mismatch")
	}
	if [14]uintptr{unsafe.Sizeof(h), unsafe.Offsetof(h.Magic), unsafe.Offsetof(h.SchemaVersion),
		unsafe.Offsetof(h.SlotsPerPort), unsafe.Offsetof(h.SlotSize), unsafe.Offsetof(h.WriterPID),
		unsafe.Offsetof(h.QPCFreq), unsafe.Offsetof(h.StartQPC), unsafe.Offsetof(h.BlockedTotal),
		unsafe.Offsetof(h.AllowedTotal), unsafe.Offsetof(h.ActiveProtectedConns),
		unsafe.Offsetof(h.PeakProtectedConns), unsafe.Offsetof(h.ActiveDelaySlots),
		unsafe.Offsetof(h.DelaySlotOverflows)} != [14]uintptr{64, 0, 4, 6, 8, 12, 16, 24, 32, 40, 48, 52, 56, 60} {
		panic("NPC Guard ConnSlotsHeader layout mismatch")
	}
	if [11]uintptr{unsafe.Sizeof(s), unsafe.Offsetof(s.SeqLock), unsafe.Offsetof(s.ConnGeneration),
		unsafe.Offsetof(s.StartQPC), unsafe.Offsetof(s.EndQPC), unsafe.Offsetof(s.VisitorIP),
		unsafe.Offsetof(s.AddrFamily), unsafe.Offsetof(s.State), unsafe.Offsetof(s.TargetPort),
		unsafe.Offsetof(s.Reserved0), unsafe.Offsetof(s.Reserved1)} != [11]uintptr{64, 0, 8, 16, 24, 32, 48, 49, 50, 52, 56} {
		panic("NPC Guard ConnSlot layout mismatch")
	}
	if unsafe.Sizeof(bans) != guardBanMMFSize || unsafe.Offsetof(bans.header) != 0 ||
		unsafe.Offsetof(bans.whitelist) != guardWhitelistOffset || unsafe.Offsetof(bans.bans) != guardBanOffset ||
		unsafe.Sizeof(conns) != guardConnMMFSize || unsafe.Offsetof(conns.header) != 0 ||
		unsafe.Offsetof(conns.slots) != 64 {
		panic("NPC Guard MMF layout mismatch")
	}
}

func guardQPC() uint64 {
	var ticks uint64
	if ok, _, _ := guardQueryCounter.Call(uintptr(unsafe.Pointer(&ticks))); ok == 0 {
		return 0
	}
	return ticks
}

func guardCreateConnSlots(suffix string) *guardConnMapping {
	name, err := windows.UTF16PtrFromString(guardConnName + suffix)
	if err != nil {
		return nil
	}
	var attributes *windows.SecurityAttributes
	if suffix == "" || windows.GetCurrentProcessToken().IsElevated() {
		sd, err := windows.SecurityDescriptorFromString(guardSDDL)
		if err != nil {
			return nil
		}
		attributes = &windows.SecurityAttributes{SecurityDescriptor: sd}
		attributes.Length = uint32(unsafe.Sizeof(*attributes))
	}
	start := guardQPC()
	if start == 0 {
		return nil
	}

	// The generated x/sys wrapper omits ERROR_ALREADY_EXISTS on a successful call.
	raw, _, status := guardCreateFileMapping.Call(uintptr(windows.InvalidHandle),
		uintptr(unsafe.Pointer(attributes)), windows.PAGE_READWRITE, 0, guardConnMMFSize,
		uintptr(unsafe.Pointer(name)))
	if raw == 0 {
		return nil
	}
	handle := windows.Handle(raw)
	reused := status == windows.ERROR_ALREADY_EXISTS
	view := (*guardConnMapping)(guardMapView(handle, windows.FILE_MAP_WRITE, guardConnMMFSize))
	if view == nil {
		windows.CloseHandle(handle)
		return nil
	}
	if reused {
		// Allow seamless takeover when Npc restarts while NpcGuard still holds a read handle to ConnSlots.
		oldPID := atomic.LoadUint32(&view.header.WriterPID)
		if oldPID != 0 && oldPID != uint32(os.Getpid()) && guardProcessAlive(oldPID) {
			windows.UnmapViewOfFile(uintptr(unsafe.Pointer(view)))
			windows.CloseHandle(handle)
			return nil
		}
		// Reset stale slots from previous exited Npc process before publishing new WriterPID.
		for p := range view.slots {
			view.slots[p][0] = ConnSlot{}
			view.slots[p][1] = ConnSlot{}
		}
	}
	// Keep the named object and writable view alive for the lifetime of NPC.
	h := &view.header
	h.SchemaVersion = guardSchemaVersion
	h.SlotsPerPort = guardSlotsPerPort
	h.SlotSize = guardSlotSize
	atomic.StoreUint32(&h.WriterPID, uint32(os.Getpid()))
	h.QPCFreq = guardFrequency
	h.StartQPC = start
	atomic.StoreUint32(&h.Magic, guardConnMagic)
	return view
}

func guardProcessAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

func guardMapView(handle windows.Handle, access uint32, size uintptr) unsafe.Pointer {
	address, err := windows.MapViewOfFile(handle, access, 0, 0, size)
	if err != nil {
		return nil
	}
	// MapViewOfFile returns an externally managed pointer encoded as a uintptr.
	return *(*unsafe.Pointer)(unsafe.Pointer(&address))
}

func guardWatchSnapshot(name *uint16) {
	<-guardWake
	ticker := time.NewTicker(guardOpenRetry)
	defer ticker.Stop()

	var unsettled uint64
	for {
		if current := (*guardBanView)(atomic.LoadPointer(&guardSnapshot)); current != nil {
			h := &current.mapping.header
			seq := atomic.LoadUint64(&h.SeqLock)
			publish, lease, flags := h.PublishQPC, h.LeaseQPC, h.Flags
			now := guardQPC()
			stable := seq == atomic.LoadUint64(&h.SeqLock)
			stale := stable && seq&1 == 0 && (flags&guardRevoked != 0 || now < publish || now-publish > lease)
			stuck := stable && seq&1 != 0 && seq == unsettled
			unsettled = 0
			if stable && seq&1 != 0 {
				unsettled = seq
			}
			if stale || stuck {
				atomic.StorePointer(&guardSnapshot, nil)
				// Retire the view and wait for the readers that acquired it.
				const retired = -1 << 30
				atomic.AddInt32(&current.readers, retired)
				for atomic.LoadInt32(&current.readers) != retired {
					time.Sleep(time.Millisecond)
				}
				windows.UnmapViewOfFile(uintptr(unsafe.Pointer(current.mapping)))
			}
		}

		if atomic.LoadPointer(&guardSnapshot) == nil {
			raw, _, _ := guardOpenFileMapping.Call(windows.FILE_MAP_READ, 0, uintptr(unsafe.Pointer(name)))
			if raw != 0 {
				handle := windows.Handle(raw)
				mapping := (*guardBanMapping)(guardMapView(handle, windows.FILE_MAP_READ, guardBanMMFSize))
				windows.CloseHandle(handle)
				if mapping != nil {
					atomic.StorePointer(&guardSnapshot, unsafe.Pointer(&guardBanView{mapping: mapping}))
					unsettled = 0
				}
			}
		}
		<-ticker.C
	}
}

func guardNormalizeIP(ip net.IP) guardIP {
	var normalized guardIP
	if v4 := ip.To4(); v4 != nil {
		normalized.family = 4
		copy(normalized.bytes[:4], v4)
	} else if v6 := ip.To16(); v6 != nil {
		normalized.family = 6
		copy(normalized.bytes[:], v6)
	}
	return normalized
}

func guardParseIP(host string) net.IP {
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 && strings.Contains(host[:zone], ":") {
		host = host[:zone]
	}
	return net.ParseIP(host)
}

func guardCheckLink(connType, target, remoteAddr string) (guardLink, bool) {
	if connType != "tcp" {
		return guardLink{}, false
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return guardLink{}, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if _, protected := guardPorts[uint16(port)]; err != nil || !protected {
		return guardLink{}, false
	}
	if host != "" && !strings.EqualFold(host, "localhost") {
		ip := guardParseIP(host)
		if _, local := guardLocalIPs[guardNormalizeIP(ip)]; ip == nil || (!local && !ip.IsLoopback()) {
			return guardLink{}, false
		}
	}

	if visitorHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		remoteAddr = visitorHost
	}
	link := guardLink{targetPort: uint16(port), visitor: guardNormalizeIP(guardParseIP(remoteAddr))}
	if guardCheckBan(link.visitor) {
		guardRecordBlock()
		return link, true
	}
	return link, false
}

func guardCheckBan(visitor guardIP) bool {
	view := (*guardBanView)(atomic.LoadPointer(&guardSnapshot))
	if view == nil {
		select {
		case guardWake <- struct{}{}:
		default:
		}
		return false
	}
	if visitor.family == 0 {
		return false
	}
	if atomic.AddInt32(&view.readers, 1) <= 0 {
		atomic.AddInt32(&view.readers, -1)
		return false
	}
	blocked := guardReadSnapshot(view.mapping, visitor)
	atomic.AddInt32(&view.readers, -1)
	return blocked
}

func guardReadSnapshot(mapping *guardBanMapping, visitor guardIP) bool {
	h := &mapping.header
	for attempt := 0; attempt < 4; attempt++ {
		seq := atomic.LoadUint64(&h.SeqLock)
		if seq&1 != 0 {
			continue
		}
		if h.Magic != guardBanMagic || h.SchemaVersion != guardSchemaVersion ||
			h.Flags&(guardEnforce|guardRevoked) != guardEnforce || h.QPCFreq != guardFrequency ||
			h.WhitelistOffset != guardWhitelistOffset || h.BanOffset != guardBanOffset {
			return false
		}
		whitelistCount, banCount := h.WhitelistCount, h.BanCount
		if whitelistCount > guardMaxWhitelist || banCount > guardMaxBans {
			return false
		}

		publish, lease := h.PublishQPC, h.LeaseQPC
		now := guardQPC()
		if now == 0 || now < publish || now-publish > lease {
			return false
		}

		blocked := false
		if !guardWhitelisted(mapping.whitelist[:whitelistCount], visitor) {
			blocked = guardBanned(mapping.bans[:banCount], visitor, now)
		}
		if seq == atomic.LoadUint64(&h.SeqLock) {
			return blocked
		}
	}
	return false
}

func guardWhitelisted(entries []WhitelistEntry, visitor guardIP) bool {
	maxBits := uint8(128)
	if visitor.family == 4 {
		maxBits = 32
	}
	for i := range entries {
		entry := &entries[i]
		if entry.AddrFamily != visitor.family || entry.PrefixLen > maxBits {
			continue
		}
		whole, extra := entry.PrefixLen/8, entry.PrefixLen%8
		if !bytes.Equal(visitor.bytes[:whole], entry.IP[:whole]) {
			continue
		}
		if extra == 0 || (visitor.bytes[whole]^entry.IP[whole])>>(8-extra) == 0 {
			return true
		}
	}
	return false
}

func guardBanned(entries []BanEntry, visitor guardIP, now uint64) bool {
	low, high := 0, len(entries)
	for low < high {
		mid := low + (high-low)/2
		entry := &entries[mid]
		family := entry.AddrFamily
		switch {
		case family < visitor.family:
			low = mid + 1
		case family > visitor.family:
			high = mid
		default:
			order := bytes.Compare(entry.IP[:], visitor.bytes[:])
			if order == 0 {
				return now < entry.ExpireQPC
			}
			if order < 0 {
				low = mid + 1
			} else {
				high = mid
			}
		}
	}
	return false
}

func guardDelaySettings() (min, max int64, slots uint32) {
	text := strings.SplitN(strings.TrimSpace(os.Getenv("NPC_GUARD_MICRO_DELAY_MS")), "-", 2)
	first, err := strconv.ParseUint(strings.TrimSpace(text[0]), 10, 32)
	if err != nil {
		return 0, 0, 0
	}
	last := first
	if len(text) == 2 {
		last, err = strconv.ParseUint(strings.TrimSpace(text[1]), 10, 32)
	}
	if err != nil || first > last || last == 0 {
		return 0, 0, 0
	}
	slots = 12
	if limit, err := strconv.ParseUint(strings.TrimSpace(os.Getenv("NPC_GUARD_MICRO_DELAY_SLOTS")), 10, 32); err == nil {
		slots = uint32(limit)
	}
	return int64(first), int64(last), slots
}

func guardRecordBlock() {
	if guardConnSlots == nil {
		return
	}
	h := &guardConnSlots.header
	atomic.AddUint64(&h.BlockedTotal, 1)
	if guardDelayCap == 0 {
		return
	}
	for {
		active := atomic.LoadUint32(&h.ActiveDelaySlots)
		if active >= guardDelayCap {
			atomic.AddUint32(&h.DelaySlotOverflows, 1)
			return
		}
		if atomic.CompareAndSwapUint32(&h.ActiveDelaySlots, active, active+1) {
			break
		}
	}
	delay := guardDelayMin + rand.Int63n(guardDelayMax-guardDelayMin+1)
	time.Sleep(time.Duration(delay) * time.Millisecond)
	atomic.AddUint32(&h.ActiveDelaySlots, ^uint32(0))
}

func (link guardLink) open(target net.Conn) guardConnection {
	if guardConnSlots == nil {
		return guardConnection{}
	}
	addr, ok := target.LocalAddr().(*net.TCPAddr)
	if !ok || addr.Port < 1 || addr.Port > 65535 {
		return guardConnection{}
	}
	start := guardQPC()
	if start == 0 {
		return guardConnection{}
	}

	lock := &guardSlotLocks[addr.Port%len(guardSlotLocks)]
	lock.Lock()
	slots := &guardConnSlots.slots[addr.Port]
	slot := guardOlderSlot(&slots[0], &slots[1])
	generation := atomic.AddUint64(&guardGeneration, 1)
	atomic.AddUint64(&slot.SeqLock, 1)
	slot.ConnGeneration = generation
	slot.StartQPC = start
	slot.EndQPC = 0
	slot.VisitorIP = link.visitor.bytes
	slot.AddrFamily = link.visitor.family
	slot.State = guardOpen
	slot.TargetPort = link.targetPort
	atomic.AddUint64(&slot.SeqLock, 1)
	lock.Unlock()

	h := &guardConnSlots.header
	atomic.AddUint64(&h.AllowedTotal, 1)
	active := atomic.AddUint32(&h.ActiveProtectedConns, 1)
	for peak := atomic.LoadUint32(&h.PeakProtectedConns); active > peak; peak = atomic.LoadUint32(&h.PeakProtectedConns) {
		if atomic.CompareAndSwapUint32(&h.PeakProtectedConns, peak, active) {
			break
		}
	}
	return guardConnection{generation: generation, slot: slot, sourcePort: uint16(addr.Port)}
}

func guardOlderSlot(first, second *ConnSlot) *ConnSlot {
	switch {
	case first.State == guardEmpty:
		return first
	case second.State == guardEmpty:
		return second
	case first.State == guardClosed && (second.State != guardClosed || first.EndQPC <= second.EndQPC):
		return first
	case second.State == guardClosed:
		return second
	case first.ConnGeneration <= second.ConnGeneration:
		return first
	default:
		return second
	}
}

func (c guardConnection) close() {
	if c.slot == nil {
		return
	}
	end := guardQPC()
	lock := &guardSlotLocks[int(c.sourcePort)%len(guardSlotLocks)]
	lock.Lock()
	if c.slot.ConnGeneration == c.generation {
		atomic.AddUint64(&c.slot.SeqLock, 1)
		c.slot.EndQPC = end
		c.slot.State = guardClosed
		atomic.AddUint64(&c.slot.SeqLock, 1)
	}
	lock.Unlock()
	atomic.AddUint32(&guardConnSlots.header.ActiveProtectedConns, ^uint32(0))
}
