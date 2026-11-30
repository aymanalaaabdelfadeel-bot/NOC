"""Polling core. Independent of the web UI: collects from every device in parallel, isolates failures
per device, and writes to the store. A future log-ingestion / alert layer can run beside it on the same store."""
import concurrent.futures as cf, logging, time, traceback

log = logging.getLogger('noc.poller')


class Poller:
    def __init__(self, store, cfgs, srcs, interval=60, device_deadline=90):
        self.store, self.cfgs, self.srcs = store, cfgs, srcs
        self.interval, self.deadline = interval, device_deadline
        self.pool = cf.ThreadPoolExecutor(max_workers=max(4, len(cfgs)))

    def _one(self, c, now):
        name = c['name']
        try:
            data = self.srcs[name].poll(now)
            self.store.ingest(name, c, data, now)
        except Exception as e:  # one device failing must never stop the others
            log.warning('poll failed for %s: %s', name, e)
            self.store.fail(name, c, e, now)

    def poll_all(self, now=None):
        t = now or time.time()
        futs = {self.pool.submit(self._one, c, t): c for c in self.cfgs}
        done, late = cf.wait(futs, timeout=self.deadline)
        for f in late:  # still running past the deadline: mark unreachable, let it finish in the background
            c = futs[f]
            self.store.fail(c['name'], c, 'timeout: no answer within %ds' % self.deadline, time.time())

    def run_forever(self):
        while True:
            start = time.time()
            try:
                self.poll_all()
            except Exception:
                log.error('poll cycle crashed, continuing:\n%s', traceback.format_exc())
            time.sleep(max(5, self.interval - (time.time() - start)))
