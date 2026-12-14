"""Deterministic concurrent transitions using real KV same-owner recovery semantics."""
import copy
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest
from four_eyes_logic import TransitionError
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

if __name__=='__main__':unittest.main()
