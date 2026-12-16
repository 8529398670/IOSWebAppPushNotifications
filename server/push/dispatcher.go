package push

import (
	errors "errors"
	fmt "fmt"
	http "net/http"
	sync "sync"
	atomic "sync/atomic"
	time "time"

	config "ipb/server/config"
	db "ipb/server/db"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

const (
	// JobName and JobInterval put the outbox on the Jobs screen. A send does
	// not wait for the interval: Nudge starts a run straight away.
	JobName     = "push"
	JobInterval = 30 * time.Second

	// sendsPerPass bounds how many deliveries one pass loads, and
	// sendersPerPass how many go at once, so one dead endpoint waiting out its
	// timeout holds up one slot rather than the queue.
	sendsPerPass   = 200
	sendersPerPass = 8
	// holdFor is how far ahead a run waits for the next retry rather than
	// ending. The registry only looks every 30 seconds, and the first retries
	// should not have to wait for that.
	holdFor = 20 * time.Second
	// runLimit ends a run that keeps finding work, so the Jobs screen sees one
	// finish.
	runLimit = 4 * time.Minute

	maxPayloadTrims = 12
)

// retryAfter is how long each failed attempt waits. Past the end the delivery is
// given up on. A message that matters this soon has little use after hours.
var retryAfter = []time.Duration{ 5 * time.Second , 15 * time.Second , time.Minute , 5 * time.Minute , 15 * time.Minute , time.Hour }

// Dispatcher works through every instance's outbox. It is separate from the webhooks one,
// which stops when webhooks are off, sends one at a time and backs off for hours.
type Dispatcher struct {
	// each runs visit once per instance with its database, and answers the
	// failures by scope: instances.Manager.Each.
	each     func( visit func( instance instances.Instance , store *db.Store ) error ) map[string]error
	settings *config.Holder
	client   *http.Client
	// allow is AllowedEndpoint, and only a test replaces it.
	allow func( string ) bool
	wake  chan struct{}
	stop  chan struct{}
	once  sync.Once

	// RunNow is set by main.go to the registry's way of starting this job.
	RunNow func()
}

// New makes a Dispatcher that sends over the guarded client.
func New( manager *instances.Manager , settings *config.Holder ) ( dispatcher *Dispatcher ) {
	dispatcher = &Dispatcher{
		each:     manager.Each,
		settings: settings,
		client:   NewClient(),
		allow:    AllowedEndpoint,
		wake:     make( chan struct{} , 1 ),
		stop:     make( chan struct{} ),
	}
	return
}

// Nudge says there is something to send. A run already going sees wake; if the
// run ends in the instant after looking, the next tick picks it up.
func ( dispatcher *Dispatcher ) Nudge() {
	select {
	case dispatcher.wake <- struct{}{}:
	default:
	}
	if dispatcher.RunNow != nil { dispatcher.RunNow() }
}

// Close ends a waiting run, so shutdown does not sit out holdFor.
func ( dispatcher *Dispatcher ) Close() {
	dispatcher.once.Do( func() { close( dispatcher.stop ) } )
}

type tally struct {
	sent   atomic.Int64
	failed atomic.Int64
	gone   atomic.Int64
}

// Run is the job. Only trouble with a database fails it: a push service being
// down is what the retries are for. An instance whose database fails is left
// alone for the rest of the run, and the others go on.
func ( dispatcher *Dispatcher ) Run() ( note string , err error ) {
	counts := &tally{}
	defer func() {
		note = fmt.Sprintf( "sent %d, gave up on %d, dropped %d dead devices" , counts.sent.Load() , counts.failed.Load() , counts.gone.Load() )
	}()

	broken := map[string]error{}
	defer func() {
		for scope , failure := range broken {
			err = errors.Join( err , fmt.Errorf( "%s: %w" , scope , failure ) )
		}
	}()

	deadline := time.Now().Add( runLimit )
	for time.Now().Before( deadline ) {
		busy := false
		next := time.Time{}
		failures := dispatcher.each( func( instance instances.Instance , store *db.Store ) ( visit_err error ) {
			if broken[ instance.IID ] != nil { return }
			sent , instance_next , visit_err := dispatcher.pass( store , counts )
			if visit_err != nil { return }
			busy = busy || sent
			next = sooner( next , instance_next )
			return
		} )
		for scope , failure := range failures { broken[ scope ] = failure }
		if busy { continue }

		if next.IsZero() || time.Until( next ) > holdFor {
			select {
			case <-dispatcher.wake:
				continue
			default:
				return
			}
		}
		timer := time.NewTimer( time.Until( next ) )
		select {
		case <-timer.C:
		case <-dispatcher.wake:
			timer.Stop()
		case <-dispatcher.stop:
			timer.Stop()
			return
		}
	}
	return
}

// sooner is the earlier of two times, where zero means never.
func sooner( a time.Time , b time.Time ) ( result time.Time ) {
	result = a
	if a.IsZero() || ( b.IsZero() == false && b.Before( a ) ) { result = b }
	return
}

// pass sends what one instance has due now. sent false means there was nothing,
// and next is when there will be something; zero for not at all.
func ( dispatcher *Dispatcher ) pass( store *db.Store , counts *tally ) ( sent bool , next time.Time , err error ) {
	now := time.Now().UTC()
	if _ , err = models.QueueDueRepeats( store , now ); err != nil { return }
	due , next , err := models.DuePushDeliveries( store , now , sendsPerPass )
	if err != nil { return }
	if len( due ) == 0 {
		repeat_at , repeat_err := models.NextRepeatAt( store )
		next , err = sooner( next , repeat_at ) , repeat_err
		return
	}

	// Loaded only when there is something to send, so an instance nobody
	// sends in never makes a pair.
	cfg := dispatcher.settings.Get()
	public_key , private_key , err := models.LoadVAPIDKeys( store )
	if err != nil { return }
	sender := &Sender{ PublicKey: public_key , PrivateKey: private_key , Subject: cfg.Push.Subject , Client: dispatcher.client , allow: dispatcher.allow }
	sent = true
	err = dispatcher.sendAll( store , sender , cfg.URL , due , counts )
	return
}

func ( dispatcher *Dispatcher ) sendAll( store *db.Store , sender *Sender , base_url string , due []*models.PushDelivery , counts *tally ) ( err error ) {
	slots := make( chan struct{} , sendersPerPass )
	failures := make( chan error , len( due ) )
	var waiting sync.WaitGroup
	for _ , delivery := range due {
		waiting.Add( 1 )
		slots <- struct{}{}
		go func() {
			defer waiting.Done()
			defer func() { <-slots }()
			if deliver_err := dispatcher.deliver( store , sender , base_url , delivery , counts ); deliver_err != nil {
				failures <- deliver_err
			}
		}()
	}
	waiting.Wait()
	close( failures )
	for failure := range failures {
		err = errors.Join( err , failure )
	}
	return
}

// deliver makes one attempt and decides what becomes of the row.
func ( dispatcher *Dispatcher ) deliver( store *db.Store , sender *Sender , base_url string , delivery *models.PushDelivery , counts *tally ) ( err error ) {
	now := time.Now().UTC()
	if now.After( delivery.ExpiresAt ) {
		counts.failed.Add( 1 )
		err = models.FinishPushDelivery( store , delivery.ID )
		return
	}
	subscription , get_err := models.GetPushSubscription( store , delivery.SubscriptionID )
	if errors.Is( get_err , db.ErrNotFound ) {
		err = models.FinishPushDelivery( store , delivery.ID )
		return
	}
	if get_err != nil {
		err = get_err
		return
	}
	item , item_err := models.GetInboxItem( store , delivery.UserID , delivery.ItemID )
	if errors.Is( item_err , models.ErrInboxGone ) || ( item_err == nil && item.Deleted() ) {
		err = models.FinishPushDelivery( store , delivery.ID )
		return
	}
	if item_err != nil {
		err = item_err
		return
	}
	badge , err := models.UnreadCount( store , delivery.UserID )
	if err != nil { return }
	payload , err := Payload( NotificationFor( item , base_url , badge ) )
	if err != nil { return }

	result , send_err := sender.Send( subscription , payload , delivery.ExpiresAt.Sub( now ) , UrgencyFor( item.Priority ) )
	switch {
	case send_err == nil && result.Gone:
		counts.gone.Add( 1 )
		err = models.DeletePushSubscription( store , subscription.ID )
	case send_err == nil && result.Status >= 200 && result.Status < 300:
		counts.sent.Add( 1 )
		err = models.FinishPushDelivery( store , delivery.ID )
	case send_err != nil || result.Status == http.StatusTooManyRequests || result.Status >= 500:
		if delivery.Attempts >= len( retryAfter ) {
			counts.failed.Add( 1 )
			err = models.FinishPushDelivery( store , delivery.ID )
			return
		}
		err = models.RetryPushDelivery( store , delivery.ID , now.Add( retryAfter[ delivery.Attempts ] ) )
	default:
		// Any other refusal will not change by asking again.
		counts.failed.Add( 1 )
		err = models.FinishPushDelivery( store , delivery.ID )
	}
	return
}
