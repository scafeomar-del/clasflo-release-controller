import copy
import unittest
from production_evidence import _literal_source_constants, _validate_network_transport

MODE="clasflo-internal-bridge-loopback-relay/v1"
FIELDS={"network_id":"a"*64,"network_name":"clasflo-schema-123-1","containers":6,
        "container_platform":"linux/amd64","internal":True,"host_binding_ipv4":"127.0.0.1","images":[]}
TRANSPORT={"mode":MODE,"checkpoints":["startup","post_reset","final"],"listener_host":"127.0.0.1",
           "fixed_service_ports":{"db":[55322,5432],"kong":[55321,8000]},
           "effective_docker_publications_absent":True,"exact_internal_membership_verified":True,
           "listeners_closed":True,"policy_refusals":False,"connection_counts":{"db":9,"kong":1}}
PINS={"NETWORK_TRANSPORT_MODE":MODE}

class ControllerTransport(unittest.TestCase):
    def test_legacy_requires_original_exact_fields(self):
        _validate_network_transport(FIELDS,{})
        with self.assertRaises(ValueError): _validate_network_transport({**FIELDS,"transport":TRANSPORT},{})
        with self.assertRaises(ValueError): _validate_network_transport(FIELDS,PINS)
    def test_typed_transport(self):
        _validate_network_transport({**FIELDS,"transport":TRANSPORT},PINS)
    def test_rejects_malformed_or_unsafe_relay_evidence(self):
        mutations=[
            lambda n,t: n.update(containers=5),
            lambda n,t: t.update(mode="unknown"),
            lambda n,t: t.update(checkpoints=["startup","final"]),
            lambda n,t: t.update(listener_host="0.0.0.0"),
            lambda n,t: t.update(fixed_service_ports={"db":[55322,5432],"kong":[55321,9000]}),
            lambda n,t: t.update(effective_docker_publications_absent=False),
            lambda n,t: t.update(exact_internal_membership_verified=False),
            lambda n,t: t.update(listeners_closed=False),
            lambda n,t: t.update(policy_refusals=True),
            lambda n,t: t.update(connection_counts={"db":1,"kong":0}),
            lambda n,t: t.update(connection_counts={"db":True,"kong":1}),
            lambda n,t: t.update(connection_counts={"db":1,"kong":1,"extra":1}),
            lambda n,t: t.update(extra="untrusted"),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                n,t=copy.deepcopy(FIELDS),copy.deepcopy(TRANSPORT);n["transport"]=t;mutate(n,t)
                with self.assertRaises(ValueError): _validate_network_transport(n,PINS)
    def test_unknown_producer_mode(self):
        with self.assertRaises(ValueError): _validate_network_transport({**FIELDS,"transport":TRANSPORT},{"NETWORK_TRANSPORT_MODE":"unknown"})

if __name__=="__main__": unittest.main()
