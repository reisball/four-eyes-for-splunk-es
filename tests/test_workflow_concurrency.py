"""Deterministic concurrent transitions using real KV same-owner recovery semantics."""
import copy
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest
from four_eyes_logic import PersistenceVerificationError, TransitionError
from four_eyes_workflow import DetectionWorkflow
from test_workflow import FakeDelivery, FakeRepository, allow_release
from test_dac import model

class AtomicRepository(FakeRepository):
    def __init__(self):
        super().__init__();self.lock=threading.RLock();self.barrier=None;self.pause_kind='first';self.writes=[];self.local=threading.local()
    def create_claim_once(self,claim):
        if self.barrier and ((self.pause_kind=='first' and not getattr(self.local,'seen',False)) or claim['claim_kind']==self.pause_kind):
            self.local.seen=True;self.barrier.wait(timeout=3)
        with self.lock:
            existing=self.claims.get(claim['_key'])
            if existing:return existing['owner_id']==claim['owner_id']
            self.claims[claim['_key']]=copy.deepcopy(claim);return True
    def get_claim_optional(self,key):
        with self.lock:return copy.deepcopy(self.claims.get(key))
    def update(self,record):
        with self.lock:self.writes.append(copy.deepcopy(record));super().update(record)

class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.repo=AtomicRepository();self.workflow=DetectionWorkflow(self.repo,mutation_guard=allow_release)
        self.record=self.workflow.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'test'})[0]
    def race(self,actions,records=None):
        self.repo.barrier=threading.Barrier(2)
        def decide(index):
            w=DetectionWorkflow(self.repo,mutation_guard=allow_release)
            record=(records or [self.record,self.record])[index]
            try:return w.decide(record,actions[index],'bob' if index==0 else 'carol','reviewed',record['candidate_hash'])['status']
            except TransitionError:return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(decide,[0,1]))
        return results
    def test_approve_and_reject_cannot_both_succeed(self):
        result=self.race(['approve','reject']);self.assertEqual(result.count('conflict'),1)
        self.assertEqual(len(self.repo.writes),1)
        self.assertIn(self.repo.records[self.record['_key']]['status'],['approved','rejected'])
    def test_identical_approvals_do_not_share_owner_recovery(self):
        result=self.race(['approve','approve']);self.assertCountEqual(result,['approved','conflict']);self.assertEqual(len(self.repo.writes),1)
    def test_content_approval_race_only_releases_one_snapshot(self):
        second=self.workflow.submit('alice',{'change_type':'create','reason':'test','model':dict(model(),version=1,id='aaaaaaaa-1234-4234-8234-123456789abc',name='Second')})[0]
        self.repo.pause_kind='content_release';result=self.race(['approve','approve'],[self.record,second])
        self.assertCountEqual(result,['approved','conflict'])
        self.assertEqual(sum(x['release_status']=='ready' for x in self.repo.records.values()),1)
    def test_stale_callers_cannot_overwrite_terminal_decision(self):
        self.workflow.decide(self.record,'approve','bob','',self.record['candidate_hash'])
        corrupt=dict(self.record,candidate_model='broken')
        with self.assertRaises(TransitionError):self.workflow.decide(corrupt,'reject','carol','no',self.record['candidate_hash'])
        self.assertEqual(self.workflow.reconcile(self.record['_key'],'admin')['status'],'approved')
        self.assertEqual(len(self.repo.writes),1)


class APIFirstConcurrencyTests(ConcurrencyTests):
    def setUp(self):
        self.repo=AtomicRepository();self.delivery=FakeDelivery()
        self.workflow=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
        self.record=self.workflow.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'test'})[0]
        self.repo.writes=[]

    def race(self,actions,records=None):
        self.repo.barrier=threading.Barrier(2)
        def decide(index):
            w=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
            record=(records or [self.record,self.record])[index]
            try:return w.decide(record,actions[index],'bob' if index==0 else 'carol','reviewed',record['candidate_hash'])['status']
            except TransitionError:return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(decide,[0,1]))
        return results

    def test_content_approval_race_only_releases_one_snapshot(self):
        second_model=dict(model(),version=1,name='Competing Candidate',search='index=other')
        second=self.workflow.submit('alice',{'change_type':'create','reason':'test','model':second_model})[0]
        self.repo.pause_kind='content_release';result=self.race(['approve','approve'],[self.record,second])
        self.assertCountEqual(result,['approved','conflict'])
        self.assertEqual(sum(x['release_status']=='activated' for x in self.repo.records.values()),1)
        self.assertEqual(self.delivery.activation_calls,1)

class RetryGenerationConcurrencyTests(unittest.TestCase):
    """Superseding claims after a confirmed non-activation keeps exclusion exact."""
    def setUp(self):
        self.repo=AtomicRepository();self.delivery=FakeDelivery()
        self.workflow=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
        self.record=self.workflow.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'test'})[0]
    def fail_once(self,verify_call):
        self.delivery.unavailable_on=verify_call
        with self.assertRaises(TransitionError):
            self.workflow.decide(self.record,'approve','bob','reviewed',self.record['candidate_hash'])
        self.delivery.unavailable_on=0;self.delivery.verify_calls=0;self.repo.writes=[]
        return self.repo.get(self.record['_key'])
    def race(self,record):
        self.repo.barrier=threading.Barrier(2)
        def decide(index):
            w=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
            try:return w.decide(record,'approve','bob' if index==0 else 'carol','reviewed',record['candidate_hash'])['status']
            except TransitionError:return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as pool:return list(pool.map(decide,[0,1]))
    def test_retry_after_failure_before_the_version_claim_excludes_concurrent_approvals(self):
        record=self.fail_once(2)
        self.assertCountEqual(self.race(record),['approved','conflict'])
        self.assertEqual(self.delivery.activation_calls,1)
        self.assertEqual(sum(x['release_status']=='activated' for x in self.repo.records.values()),1)
    def test_retry_after_failure_after_the_version_claim_excludes_concurrent_approvals(self):
        record=self.fail_once(3)
        self.assertCountEqual(self.race(record),['approved','conflict'])
        self.assertEqual(self.delivery.activation_calls,1)
        self.assertEqual(sum(x['release_status']=='activated' for x in self.repo.records.values()),1)
        phases=sorted(claim['phase'] for claim in self.repo.claims.values())
        self.assertEqual(phases.count('activated'),2)
        self.assertEqual(phases.count('superseded'),2)
    def test_a_claimed_attempt_in_flight_is_never_superseded_by_another_caller(self):
        self.delivery.unavailable_on=4
        with self.assertRaises(TransitionError):
            self.workflow.decide(self.record,'approve','bob','reviewed',self.record['candidate_hash'])
        self.delivery.unavailable_on=0
        record=self.repo.get(self.record['_key'])
        self.assertEqual(record['release_status'],'activation_unverified')
        with self.assertRaises(TransitionError):
            self.workflow.decide(record,'approve','carol','reviewed',record['candidate_hash'])
        self.assertEqual({claim['phase'] for claim in self.repo.claims.values()},{'activation_unverified'})

class InterruptedRepository(AtomicRepository):
    def __init__(self):super().__init__();self.fail_release_status=''
    def update(self,record):
        with self.lock:
            if self.fail_release_status and record.get('release_status')==self.fail_release_status:
                self.fail_release_status='';raise RuntimeError('KV Store write failed')
        super().update(record)

class InterruptedDecisionReconcileTests(unittest.TestCase):
    """Concurrent recovery of one interrupted approval stays exactly consistent."""
    def setUp(self):
        self.repo=InterruptedRepository();self.delivery=FakeDelivery()
        self.workflow=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
        self.record=self.workflow.submit('alice',{'change_type':'create','model':dict(model(),version=1),'reason':'test'})[0]
        self.repo.fail_release_status='activated'
        with self.assertRaises(PersistenceVerificationError):
            self.workflow.decide(self.record,'approve','bob','reviewed',self.record['candidate_hash'])
    def test_concurrent_reconciles_converge_on_one_activated_request(self):
        def run(_index):
            w=DetectionWorkflow(self.repo,mutation_guard=allow_release,delivery=self.delivery)
            return w.reconcile(self.record['_key'],'operator')['release_status']
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(run,[0,1]))
        self.assertEqual(results,['activated','activated'])
        self.assertEqual(self.delivery.activation_calls,1)
        record=self.repo.get(self.record['_key'])
        self.assertEqual((record['status'],record['decided_by'],record['decision_comment']),('approved','bob','reviewed'))
        self.assertTrue(record['es_activation_verified'])
        self.assertEqual({claim['phase'] for claim in self.repo.claims.values()},{'activated'})
    def test_a_competing_decision_cannot_overtake_the_recovered_one(self):
        record=self.repo.get(self.record['_key'])
        with self.assertRaises(TransitionError):
            self.workflow.decide(record,'approve','carol','me too',record['candidate_hash'])
        recovered=self.workflow.reconcile(self.record['_key'],'operator')
        self.assertEqual((recovered['decided_by'],recovered['release_status']),('bob','activated'))
        self.assertEqual(self.delivery.activation_calls,1)

if __name__=='__main__':unittest.main()
