package analysis

import (
	"context"
	"errors"
	"sync"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
)

// 本文件实现比赛版的有界 in-process worker pool。
//
// 架构约束（05 §5.1, 06 §7）：
//
//	比赛版不引入 Redis / RabbitMQ / Kafka。
//	允许使用 bounded goroutine worker pool，默认并发数很小（1~2 个 Full Analysis）。
//	禁止每个 HTTP 请求无界创建 goroutine。
//
// 进程异常重启后：
//
//	RUNNING 的 AnalysisRun 必须在启动 reconciliation 中被标记为 FAILED，
//	不能让 RUNNING 永远卡死（05 §5.1）。

// ErrQueueFull 表示分析队列已满。
//
// 队列必须有界：比赛版是单机原型，无界队列会在请求洪峰下耗尽内存。
var ErrQueueFull = errors.New("analysis: analysis queue is full")

// errPoolClosed 表示 worker pool 已关闭。
var errPoolClosed = errors.New("analysis: worker pool is closed")

// Job 是一次待执行的分析任务。
//
// 它只携带定位信息，不携带快照数据：
// worker 在真正执行时会重新读取 live 状态，因为排队期间集群可能已经变化。
type Job struct {
	AnalysisRunID string
	WorkloadRef   domain.WorkloadRef
}

// Handler 是 worker 实际执行的任务函数。
type Handler func(ctx context.Context, job Job) error

// Pool 是一个有界、可关闭的任务队列。
type Pool struct {
	handler Handler
	queue   chan Job
	ctx     context.Context
	cancel  context.CancelFunc

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup

	// workers 记录启动的 worker 数量，供测试与健康检查使用。
	workers int
}

// PoolOptions 配置 worker pool。
type PoolOptions struct {
	// Workers 是并发 worker 数量。<= 0 时使用 DefaultWorkers。
	Workers int
	// QueueSize 是队列容量。<= 0 时使用 DefaultQueueSize。
	QueueSize int
	// Handler 是任务处理函数，必填。
	Handler Handler
}

const (
	// DefaultWorkers 是比赛版默认并发数。
	// 05 §5.1 建议 1~2 个 Full Analysis：Trivy 等外部工具本身很重。
	DefaultWorkers = 2
	// DefaultQueueSize 是默认队列容量。队列满时立即返回 ErrQueueFull，
	// 而不是无限排队。
	DefaultQueueSize = 32
)

// NewPool 启动 worker pool。
func NewPool(opts PoolOptions) (*Pool, error) {
	if opts.Handler == nil {
		return nil, errors.New("analysis: pool handler must not be nil")
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}

	workerCtx, cancel := context.WithCancel(context.Background())
	pool := &Pool{
		handler: opts.Handler,
		queue:   make(chan Job, queueSize),
		done:    make(chan struct{}),
		workers: workers,
		ctx:     workerCtx,
		cancel:  cancel,
	}

	pool.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go pool.run()
	}
	return pool, nil
}

// run 是单个 worker 的主循环。
func (p *Pool) run() {
	defer p.wg.Done()
	for {
		select {
		case <-p.done:
			return
		case job, ok := <-p.queue:
			if !ok {
				return
			}
			// handler 内部必须自己处理错误：单次分析失败不能杀死 worker，
			// 否则后续任务将永远无人处理。
			_ = p.handler(p.ctx, job)
		}
	}
}

// Submit 尝试入队。
//
// 队列满时立即返回 ErrQueueFull，绝不阻塞 HTTP 请求。
func (p *Pool) Submit(job Job) error {
	if p == nil {
		return errPoolClosed
	}
	select {
	case <-p.done:
		return errPoolClosed
	default:
	}

	select {
	case p.queue <- job:
		return nil
	case <-p.done:
		return errPoolClosed
	default:
		return ErrQueueFull
	}
}

// QueueLength 返回当前排队中的任务数，供观测使用。
func (p *Pool) QueueLength() int {
	if p == nil {
		return 0
	}
	return len(p.queue)
}

// Workers 返回 worker 数量。
func (p *Pool) Workers() int {
	if p == nil {
		return 0
	}
	return p.workers
}

// Close 停止接收新任务并等待在执行的 worker 结束。
//
// Close 是幂等的：重复调用安全。关闭时取消正在运行的分析，使读取器和
// 子进程及时收尾；尚未取出的 Job 保留在持久化 PENDING 状态，由启动时
// Reconcile 明确收尾，避免在关闭的服务中伪造执行结果。
func (p *Pool) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		close(p.done)
		// Cancel active readers/scanners before waiting. The handler uses a
		// separate bounded context to persist the terminal Run status.
		p.cancel()
		p.wg.Wait()
	})
}
