package bmp430

import (
	"errors"
	"sync"

	"xvertile/akamai-bmp/bap430"
	"xvertile/akamai-bmp/dm"
)

type BotManager struct {
	mu         sync.Mutex
	session    *bap430.Session
	initErr    error
	collection *bap430.Collection
	signals    bap430.Signals
	device     dm.Device
	challenge  bool
}

func NewStable(app string, lang string, challenge bool, powURL string, devices dm.DeviceManager) *BotManager {
	session, err := bap430.New()
	return &BotManager{session: session, initErr: err, challenge: challenge}
}

func (bm *BotManager) Configure(collection bap430.Collection, signals bap430.Signals, device dm.Device) {
	collection.Fields = append([]bap430.Field(nil), collection.Fields...)
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.collection = &collection
	bm.signals = signals
	bm.device = device
}

func (bm *BotManager) GenerateSensorData() (string, error) {
	if bm == nil {
		return "", errors.New("4.3.0 manager is nil")
	}
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if bm.initErr != nil {
		return "", bm.initErr
	}
	if bm.session == nil {
		return "", errors.New("4.3.0 manager must be initialized with NewStable")
	}
	if bm.collection == nil {
		return "", errors.New("4.3.0 requires collected fields: call Configure or include collection in the HTTP request")
	}
	if bm.challenge && bm.signals.PoWResponse == "" {
		return "", errors.New("4.3.0 challenge mode requires a collected pow_response")
	}
	return bm.session.Generate(*bm.collection, bm.signals)
}

func (bm *BotManager) GetAndroidId() string {
	if bm == nil {
		return ""
	}
	bm.mu.Lock()
	defer bm.mu.Unlock()
	return bm.device.AndroidID
}

func (bm *BotManager) GetDevice() dm.Device {
	if bm == nil {
		return dm.Device{}
	}
	bm.mu.Lock()
	defer bm.mu.Unlock()
	return bm.device
}
