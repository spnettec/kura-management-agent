"""Explicit same-host transport configuration, without changing identity evidence."""
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid
import test_retained_enrollment_source as fixture
import test_retained_business_source as business_fixture
native=fixture.native


@unittest.skipUnless(os.geteuid()==0,'disposable Root Linux fixture required')
class NativeTransportTests(unittest.TestCase):
    def setUp(self):
        self.case=fixture.RetainedEnrollmentSourceTests('runTest');self.case.setUp();self.addCleanup(self.case.doCleanups)
        self.profile,self.setup,self.source=self.case.profile,self.case.setup,self.case.source
        self.switch=native.KuraRemoteSwitch(self.profile);self.switch.authorize(str(uuid.uuid4()))
        self.control=native.NativeTransport(self.profile);self.operation=str(uuid.uuid4())
        receipt,_=self.control.receipt(self.case.local);self.original=receipt['material']['endpoint']
        parsed=urlsplit(self.original);host='['+parsed.hostname+']' if ':' in parsed.hostname else parsed.hostname
        self.endpoint='https://'+host+':'+str(19444 if parsed.port!=19444 else 29444)
        self.before,self.summary=self.source.enrolled_snapshot(self.case.local)
        self.env=self.source.raw(native.V2_CONFIG+'/agent.env');self.sealed=self.case.case.sealed_files()
        self.enterContext(patch.object(native.RetainedBusiness,'inspect',side_effect=self.empty_inventory))

    def empty_inventory(self,package,package_sha,identity,initialization):
        path=self.setup.path(native.V2_STATE+'/results.sqlite')
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
            counts={name:db.execute('SELECT count(*) FROM '+name).fetchone()[0] for name in self.source.TABLES}
        raw=path.read_bytes()
        return {'schemaVersion':1,'profile':'native-retained-state-inspection-v1',
                'nativeUid':identity['uid'],'nativeGid':identity['gid'],'noNewPrivileges':True,
                'inputFiles':{'results.sqlite':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}},
                'inventory':{'schemaVersion':1,'profile':'native-execution-inventory-v1',
                             'initializationId':initialization,'tableCounts':counts,'executionStates':{},
                             'unresolvedExecutions':0,'schemaSha256':'a'*64,'logicalSha256':'b'*64,
                             'recordsChanged':False,'replayPerformed':False}}

    def assert_retained(self):
        state,summary=self.source.enrolled_snapshot(self.case.local,include_transport=False)
        self.assertEqual(state,self.before);self.assertEqual(summary,self.summary)
        self.assertEqual(self.source.raw(native.V2_CONFIG+'/agent.env'),self.env)
        self.assertEqual(self.case.case.sealed_files(),self.sealed);self.assertEqual(self.case.case.local.dispatches,1)

    def configure(self):return self.control.configure(self.operation,self.endpoint)

    def test_one_root_configuration_changes_no_identity_grant_environment_or_remote_decision(self):
        result=self.configure();self.assertEqual((result['state'],result['currentReadiness']),('APPLIED','READY'))
        config=self.control.check();self.assertEqual((config['originalEndpoint'],config['endpoint']),(self.original,self.endpoint))
        self.assertEqual(config['identityReceiptSha256'],self.summary['identityReceiptSha256']);self.assertFalse(config['remoteEnabled'])
        self.assertEqual(len(self.control.proof_assets()),7);self.profile.check();self.assert_retained()

    def test_duplicate_id_is_readonly_and_different_payload_or_new_id_cannot_replace_configuration(self):
        self.configure();path=self.setup.path(self.control.PUBLIC);before=path.stat()
        self.assertEqual(self.configure()['state'],'APPLIED')
        with self.assertRaisesRegex(RuntimeError,'parameters changed'):self.control.configure(self.operation,self.endpoint+'/')
        with self.assertRaisesRegex(RuntimeError,'Review the current transport'):self.control.configure(str(uuid.uuid4()),self.endpoint)
        self.assertEqual(before,path.stat());self.assert_retained()

    def interrupted(self,target,method):
        real=getattr(self.source,method)
        def fault(name,*args,**kwargs):
            real(name,*args,**kwargs)
            if name==target:raise OSError('after original transport boundary')
        with patch.object(self.control.source,method,side_effect=fault):
            with self.assertRaises(OSError):self.configure()
        self.assertEqual(self.control.status(self.operation)['state'],'UNKNOWN')
        with self.assertRaises(RuntimeError):self.profile.check()
        with self.assertRaisesRegex(RuntimeError,'original transport'):self.control.complete(str(uuid.uuid4()))
        before=self.setup.path(target).stat()
        self.assertEqual(self.control.complete(self.operation)['state'],'APPLIED')
        if target!=self.control.PENDING:self.assertEqual(before,self.setup.path(target).stat())
        self.profile.check();self.assert_retained()

    def test_original_global_intent_completes_before_private_index_exists(self):self.interrupted(self.control.PENDING,'immutable')
    def test_lost_private_intent_reply_completes_same_operation(self):self.interrupted(self.control.record(self.operation,'intent.json'),'immutable')
    def test_lost_publication_reply_never_replaces_the_original_config(self):self.interrupted(self.control.PUBLIC,'replace')
    def test_lost_current_pointer_reply_never_replaces_the_pointer(self):self.interrupted(self.control.CURRENT,'replace')
    def test_lost_result_reply_completes_only_original_publication(self):self.interrupted(self.control.record(self.operation,'result.json'),'immutable')

    def test_original_v1_pending_and_result_remain_readable_without_a_new_business_probe(self):
        def retain_v1(name,data):
            self.assertEqual(name,self.control.PENDING)
            ticket=json.loads(data)
            ticket.pop('retainedBusiness')
            ticket['schemaVersion']=1
            self.source.immutable(name,self.profile.encode(ticket))
            raise OSError('legacy intent retained')

        with patch.object(self.control.source,'immutable',side_effect=retain_v1):
            with self.assertRaisesRegex(OSError,'legacy intent retained'):self.configure()
        with patch.object(native.RetainedBusiness,'inspect',side_effect=AssertionError('historical probe')):
            self.assertEqual(self.control.complete(self.operation)['state'],'APPLIED')
            self.assertEqual(self.control.status(self.operation)['currentReadiness'],'READY')
            self.assert_retained()

    def test_pending_state_or_code_epoch_change_is_preserved_and_refused(self):
        real=self.control.source.immutable
        def fault(name,*args,**kwargs):
            real(name,*args,**kwargs)
            if name==self.control.PENDING:raise OSError('after original intent')
        with patch.object(self.control.source,'immutable',side_effect=fault):
            with self.assertRaises(OSError):self.configure()
        before=self.setup.path(native.V2_CONFIG+'/agent.env').read_bytes()
        self.setup.path(native.V2_CONFIG+'/agent.env').write_bytes(before+b'UNKNOWN_OPTION=1\n')
        with self.assertRaises(RuntimeError):self.control.complete(self.operation)
        self.assertFalse(self.setup.path(self.control.PUBLIC).exists());self.assertTrue(self.setup.path(self.control.PENDING).exists())

    def test_inconsistent_global_identity_scope_is_refused_before_any_publication(self):
        real=self.control.source.immutable
        def fault(name,*args,**kwargs):
            real(name,*args,**kwargs)
            if name==self.control.PENDING:raise OSError('after original intent')
        with patch.object(self.control.source,'immutable',side_effect=fault):
            with self.assertRaises(OSError):self.configure()
        original=self.source.json(self.control.PENDING)
        for field,value in [('identityReceiptSha256','f'*64),('gatewayId','foreign-gateway'),('originalEndpoint','https://'+urlsplit(self.original).hostname+':34444')]:
            with self.subTest(field=field):
                ticket=json.loads(json.dumps(original));ticket['config'][field]=value
                self.setup.path(self.control.PENDING).write_text(self.profile.encode(ticket))
                with self.assertRaises(RuntimeError):self.control.complete(self.operation)
                self.assertFalse(self.setup.path(self.control.PUBLIC).exists())
                self.assertFalse(self.setup.path(self.control.CURRENT).exists())

    def test_missing_current_proof_keeps_original_fate_but_refuses_startup_or_new_config(self):
        self.configure();self.setup.path(self.control.CURRENT).unlink()
        result=self.control.status(self.operation);self.assertEqual((result['state'],result['currentReadiness']),('APPLIED','REFUSED'))
        with self.assertRaisesRegex(RuntimeError,'proof is missing'):self.profile.check()
        with self.assertRaises(RuntimeError):self.control.configure(str(uuid.uuid4()),self.endpoint)

    def test_mutated_current_receipt_or_foreign_gateway_is_not_a_configuration_target(self):
        self.configure();path=self.setup.path(native.V2_STATE+'/enrollment/identity.json');value=json.loads(path.read_text())
        value['material']['gatewayId']='another-gateway';path.write_text(json.dumps(value))
        with self.assertRaisesRegex(RuntimeError,'identity scope changed'):self.control.check()

    def test_foreign_installation_is_checked_before_any_saved_transport_request_path(self):
        for action,method in [('configure-native-transport-endpoint','configure'),('complete-native-transport-endpoint','complete'),('native-transport-endpoint-status','status')]:
            with self.subTest(action=action),patch.object(native.NativeTransport,method) as invoked:
                with self.assertRaisesRegex(RuntimeError,'Different native installation'):
                    self.profile.transport_action(action,self.operation,str(uuid.uuid4()),self.endpoint if method=='configure' else None)
                invoked.assert_not_called()

    def test_address_cannot_include_other_schemes_credentials_paths_or_queries(self):
        host=urlsplit(self.original).hostname
        for address in ['http://'+host+':19444','https://user@'+host+':19444',
                        'https://'+host+':19444/path','https://'+host+':19444?q=1','https://'+host+':19444#fragment',
                        'https://'+host+':0','https://'+host+':','https://'+host+':65536',self.original]:
            with self.subTest(address=address),self.assertRaises(RuntimeError):self.control.configure(self.operation,address)
        self.assertFalse(self.setup.path(self.control.PENDING).exists());self.assert_retained()

    def test_inspection_keeps_registered_address_and_rejects_a_port_alias(self):
        initial = self.profile.namespace()[1]['operationId']
        before = self.control.inspect(initial)
        self.assertEqual(before['state'], 'UNCONFIGURED')
        self.assertEqual(before['originalEndpoint'], before['endpoint'])
        alias = before['originalEndpoint'].replace('center.example.invalid', 'CENTER.EXAMPLE.INVALID')
        with self.assertRaisesRegex(RuntimeError, 'address must differ'):
            self.control.configure(self.operation, alias)
        self.assertEqual(self.control.inspect(initial), before)
        self.configure()
        after = self.control.inspect(initial)
        self.assertEqual(after['state'], 'CONFIGURED')
        self.assertEqual(after['requestId'], self.operation)
        self.assertEqual(after['originalEndpoint'], before['originalEndpoint'])
        self.assertEqual(after['endpoint'], self.endpoint)
        self.assert_retained()

    def test_bad_tls_proof_does_not_create_an_intent_or_clear_the_predecessor(self):
        self.configure()
        before={path:path.read_bytes() for path in self.control.proof_assets() if path.is_file()}
        operation=str(uuid.uuid4())
        with patch.object(self.control,'prove_authority',side_effect=RuntimeError('key mismatch')):
            result=self.control.configure(operation,'https://other.example.invalid',self.operation)
        self.assertEqual(result['state'],'REJECTED')
        self.assertEqual(result['reason'],'TLS_AUTHORITY_UNVERIFIED')
        self.assertFalse(self.setup.path(self.control.PENDING).exists())
        self.assertEqual(before,{path:path.read_bytes() for path in before})

    def test_cross_host_completion_keeps_the_original_proof_after_interruption(self):
        self.configure()
        target='https://new.example.invalid:'+str(urlsplit(self.endpoint).port)
        operation=str(uuid.uuid4())
        proof={'currentEndpoint':self.endpoint,'targetEndpoint':target,'serverKeySha256':'a'*64}
        original=self.source.json(self.control.CURRENT)
        publish=self.control.source.immutable

        def lose_reply(path,*args,**kwargs):
            publish(path,*args,**kwargs)
            if path==self.control.PENDING:
                raise OSError('proof recorded before interruption')

        with patch.object(self.control,'prove_authority',return_value=proof) as verify, \
                patch.object(self.control.source,'immutable',side_effect=lose_reply):
            with self.assertRaisesRegex(OSError,'proof recorded'):
                self.control.configure(operation,target,self.operation)
            verify.assert_called_once_with(self.profile.descriptor(),self.endpoint,target)

        with patch.object(self.control,'prove_authority',side_effect=AssertionError('do not repeat proof')):
            self.assertEqual(self.control.complete(operation)['currentReadiness'],'READY')
        intent=self.source.json(self.control.record(operation,'intent.json'))
        self.assertEqual(intent['previousPublication'],original)
        self.assertEqual(intent['serverAuthority'],proof)
        self.assertEqual(self.control.check()['endpoint'],target)
        self.assert_retained()

    def test_schema_extra_fields_booleans_and_unsealed_flags_are_refused(self):
        self.configure();config=self.control.check()
        for key,value in [('schemaVersion',True),('nativeUid',True),('minimumBindingGeneration',True),('remoteEnabled',True),('unitStarted',True),('arbitraryPath','/tmp/other')]:
            with self.subTest(key=key),self.assertRaises(RuntimeError):self.control.validate_config({**config,key:value})

    def test_changed_result_bytes_cannot_report_original_applied_fate(self):
        self.configure();p=self.setup.path(self.control.record(self.operation,'result.json'));p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaisesRegex(RuntimeError,'result or publication proof changed'):self.control.status(self.operation)

    def test_return_to_registered_port_preserves_history_and_refuses_a_stale_reviewer(self):
        self.configure()
        original=self.source.json(self.control.CURRENT)
        files={p:p.read_bytes() for p in self.control.proof_assets()
               if p.is_file() and self.operation in str(p)}
        operation=str(uuid.uuid4())
        with self.assertRaisesRegex(RuntimeError,'Review the current transport'):
            self.control.configure(operation,self.original,str(uuid.uuid4()))
        self.assertEqual(self.control.configure(operation,self.original,self.operation)['currentReadiness'],'READY')
        self.assertEqual(self.control.check()['endpoint'],self.original)
        self.assertEqual(self.source.json(self.control.record(operation,'intent.json'))['previousPublication'],original)
        self.assertEqual(self.control.status(self.operation)['state'],'APPLIED')
        self.assertEqual(self.control.status(self.operation)['currentReadiness'],'REFUSED')
        self.assertEqual(len(self.control.proof_assets()),11)
        self.assertEqual(files,{p:p.read_bytes() for p in files})
        self.assert_retained()

    def test_interrupted_replacement_resumes_only_the_reviewed_predecessor(self):
        self.configure()
        operation=str(uuid.uuid4())
        replace=self.control.source.replace

        def lose_reply(path,*args,**kwargs):
            replace(path,*args,**kwargs)
            if path==self.control.PUBLIC:raise OSError('after replacing the public port')

        with patch.object(self.control.source,'replace',side_effect=lose_reply):
            with self.assertRaisesRegex(OSError,'replacing the public port'):
                self.control.configure(operation,self.original,self.operation)
        self.assertEqual(self.control.status(operation)['state'],'UNKNOWN')
        self.assertEqual(self.control.status(self.operation)['state'],'APPLIED')
        with self.assertRaisesRegex(RuntimeError,'original outcome'):
            self.profile.check()
        with self.assertRaisesRegex(RuntimeError,'original transport'):
            self.control.complete(str(uuid.uuid4()))
        self.assertEqual(self.control.complete(operation)['currentReadiness'],'READY')
        self.assertEqual(self.control.check()['endpoint'],self.original)
        self.assert_retained()

    def test_modified_predecessor_blocks_current_release_and_preservation(self):
        self.configure()
        self.control.configure(str(uuid.uuid4()),self.original,self.operation)
        file=self.setup.path(self.control.record(self.operation,'result.json'))
        file.write_bytes(file.read_bytes()+b' ')
        with self.assertRaisesRegex(RuntimeError,'result or publication proof changed'):
            self.profile.check()
        with self.assertRaisesRegex(RuntimeError,'result or publication proof changed'):
            self.control.proof_assets()

    def test_source_evolution_preserves_original_transport_and_switch_proofs(self):
        self.configure();paths=self.control.proof_assets()+self.switch.proof_assets()
        before={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}
        self.assertEqual(self.case.prepare()['state'],'UNKNOWN');self.case.case.install()
        self.assertEqual(self.source.finish(self.case.case.f.pair)['state'],'APPLIED');self.profile.check()
        self.assertEqual(before,{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()})
        self.assertEqual(self.control.status(self.operation)['currentReadiness'],'READY');self.assert_retained()


@unittest.skipUnless(os.geteuid()==0,'disposable Root Linux fixture required')
class NativeTransportBusinessTests(unittest.TestCase):
    def setUp(self):
        self.case=business_fixture.RetainedBusinessSourceTests('runTest')
        self.addCleanup(self.case.doCleanups)
        original=fixture.RetainedEnrollmentSourceTests.setUp

        def authorize_before_execution(case):
            original(case)
            native.KuraRemoteSwitch(case.profile).authorize(str(uuid.uuid4()))

        with patch.object(fixture.RetainedEnrollmentSourceTests,'setUp',authorize_before_execution):
            self.case.setUp()
        self.control=native.NativeTransport(self.case.profile)
        self.operation=str(uuid.uuid4())
        self.endpoint='https://center.example.invalid:19444'

    def terminal_inventory(self,*args):
        report=self.case.inspection(*args)
        report['inventory']['executionStates']={'SUCCEEDED':3}
        report['inventory']['unresolvedExecutions']=0
        return report

    def test_migrate_port_with_terminal_execution_wal_preserves_original_inputs_and_ack(self):
        original=self.control.source.replace

        def lose_publication_reply(path,*args,**kwargs):
            original(path,*args,**kwargs)
            if path==self.control.PUBLIC:raise OSError('original publication reply lost')

        with patch.object(native.RetainedBusiness,'execute',side_effect=self.terminal_inventory), \
                patch.object(self.control.source,'replace',side_effect=lose_publication_reply):
            with self.assertRaisesRegex(OSError,'publication reply lost'):
                self.control.configure(self.operation,self.endpoint)
        ticket=self.control.source.json(self.control.PENDING)
        self.assertEqual(ticket['retainedBusiness']['inventory']['executionStates'],{'SUCCEEDED':3})
        self.assertEqual(self.control.status(self.operation)['state'],'UNKNOWN')
        with patch.object(native.RetainedBusiness,'execute',side_effect=self.terminal_inventory):
            self.assertEqual(self.control.complete(self.operation)['currentReadiness'],'READY')
        self.assertEqual(self.control.check()['endpoint'],self.endpoint)
        self.case.assert_preserved()

    def test_unsettled_execution_never_creates_transport_intent(self):
        with self.assertRaisesRegex(RuntimeError,'Unsettled original executions'):
            self.control.configure(self.operation,self.endpoint)
        self.assertFalse(self.case.setup.path(self.control.PENDING).exists())
        self.assertFalse(self.case.setup.path(self.control.PUBLIC).exists())
        self.case.assert_preserved()


if __name__=='__main__':unittest.main()
