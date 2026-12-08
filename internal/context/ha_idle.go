package context

import (
	"errors"
	"time"
)

type haIdleState struct {
	Phase            string
	Deadline         time.Time
	ImplicitDuration time.Duration
}

func validateHAIdle(state haIdleState, t3512 int) error {
	switch state.Phase {
	case "none":
		if t3512 <= 0 && state.Deadline.IsZero() && state.ImplicitDuration == 0 {
			return nil
		}
	case "mobile":
		if t3512 > 0 && !state.Deadline.IsZero() && state.ImplicitDuration > 0 {
			return nil
		}
	case "implicit":
		if t3512 > 0 && !state.Deadline.IsZero() && state.ImplicitDuration == 0 {
			return nil
		}
	}
	return errors.New("invalid idle reachability timer")
}

func idleHAState(ue *AmfUe) (*haIdleState, error) {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	state := &haIdleState{Phase: "none"}
	switch {
	case ue.MobileReachableTimer != nil && ue.ImplicitDeregistrationTimer == nil:
		state.Phase, state.Deadline = "mobile", ue.mobileReachableDeadline
		state.ImplicitDuration = time.Duration(ue.T3512Value)*time.Second + mobileReachableTimerMargin
	case ue.ImplicitDeregistrationTimer != nil && ue.MobileReachableTimer == nil:
		state.Phase, state.Deadline = "implicit", ue.implicitDeregistrationDeadline
	case ue.MobileReachableTimer != nil || ue.ImplicitDeregistrationTimer != nil:
		return nil, errors.New("conflicting idle reachability timers")
	}
	if err := validateHAIdle(*state, ue.T3512Value); err != nil {
		return nil, err
	}
	return state, nil
}

func (s *haStore) resumeIdleTimers() {
	// An already-expired callback must not snapshot a partially resumed idle set.
	s.mu.Lock()
	defer s.mu.Unlock()
	for ue, state := range s.idleTimers {
		ue.RanUeMu.Lock()
		switch state.Phase {
		case "mobile":
			ue.startMobileReachableUntil(state.Deadline, state.ImplicitDuration)
		case "implicit":
			ue.startImplicitDeregistrationUntil(state.Deadline)
		}
		ue.RanUeMu.Unlock()
	}
	s.idleTimers = nil
}
