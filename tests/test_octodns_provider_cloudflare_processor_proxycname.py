from unittest import TestCase

from helpers import UNMANAGED, with_managed_by, without_managed_by

from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.zone import Zone

from octodns_cloudflare import CloudflareProvider
from octodns_cloudflare.processor.proxycname import ProxyCNAME


class TestProxyCNAME(TestCase):
    def test_proxy_cname(self):
        processor = ProxyCNAME('test')

        zone = Zone('unit.tests.', [])  # Simulate what we want
        zone_empty = Zone(
            'unit.tests.', []
        )  # Simulate there being nothing existing
        zone_expected_cf = Zone(
            'unit.tests.', []
        )  # What the processor should produce based off what we want for Cloudflare provider
        zone_expected_other = Zone(
            'unit.tests.', []
        )  # What the processor should produce based off what we want for other providers

        # Zone of what we want
        proxyable = Record.new(
            zone,
            'good',
            {
                'type': 'A',
                'ttl': 300,
                'value': '1.2.3.4',
                'octodns': {'cloudflare': {'proxied': True}},
            },
        )
        proxyable_root = Record.new(
            zone,
            '',
            {
                'type': 'A',
                'ttl': 300,
                'value': '1.2.3.4',
                'octodns': {'cloudflare': {'proxied': True}},
            },
        )
        non_proxyable = Record.new(
            zone,
            'bad',
            {
                'type': 'TXT',
                'ttl': 300,
                'value': 'test',
                'octodns': {'cloudflare': {'proxied': True}},
            },
        )
        zone.add_record(proxyable)
        zone.add_record(proxyable_root)
        zone.add_record(non_proxyable)

        # Expected for both Cloudflare / other providers
        expected_non_proxyable = Record.new(
            zone,
            'bad',
            {
                'type': 'TXT',
                'ttl': 300,
                'value': 'test',
                '_octodns': {'cloudflare': {'proxied': True}},
            },
        )

        # Expected result in Cloudflare provider
        expected_cf_proxyable = Record.new(
            zone,
            'good',
            {
                'type': 'A',
                'ttl': 300,
                'value': "1.2.3.4",
                '_octodns': {'cloudflare': {'proxied': True}},
            },
        )
        expected_cf_proxyable_root = Record.new(
            zone,
            '',
            {
                'type': 'A',
                'ttl': 300,
                'value': "1.2.3.4",
                '_octodns': {'cloudflare': {'proxied': True}},
            },
        )
        zone_expected_cf.add_record(expected_cf_proxyable)
        zone_expected_cf.add_record(expected_cf_proxyable_root)
        zone_expected_cf.add_record(expected_non_proxyable)

        # Expected result in other providers
        expected_other_proxyable = Record.new(
            zone,
            'good',
            {
                'type': 'CNAME',
                'ttl': 300,
                'value': "good.unit.tests.cdn.cloudflare.net.",
                '_octodns': {'cloudflare': {'proxied': True}},
            },
        )
        expected_other_proxyable_root = Record.new(
            zone,
            '',
            {
                'type': 'ALIAS',
                'ttl': 300,
                'value': "unit.tests.cdn.cloudflare.net.",
                '_octodns': {'cloudflare': {'proxied': True}},
            },
        )
        zone_expected_other.add_record(expected_other_proxyable)
        zone_expected_other.add_record(expected_other_proxyable_root)
        zone_expected_other.add_record(expected_non_proxyable)

        # Process / check Cloudflare provider destined records
        cloudflare_provider = CloudflareProvider(
            'test', 'email', 'token', retry_period=0
        )
        processed_cf_desired, processed_cf_existing = (
            processor.process_source_and_target_zones(
                zone, zone_empty, cloudflare_provider
            )
        )
        self.assertEqual(zone_expected_cf.records, processed_cf_desired.records)

        # Process / check other provider destined records
        yaml_provider = YamlProvider('test', 'test', escaped_semicolons=False)
        processed_other_desired, processed_other_existing = (
            processor.process_source_and_target_zones(
                zone, zone_empty, yaml_provider
            )
        )
        self.assertEqual(
            zone_expected_other.records, processed_other_desired.records
        )

    def _process(self, octodns):
        # returns the source record, the result, and the resulting changes
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'www',
            {
                'type': 'A',
                'ttl': 300,
                'value': '1.2.3.4',
                'octodns': {'cloudflare': {'proxied': True}, **octodns},
            },
        )
        zone.add_record(record)
        existing = Zone('unit.tests.', [])
        target = YamlProvider('test', 'test', escaped_semicolons=False)
        desired, existing = ProxyCNAME('proxy').process_source_and_target_zones(
            zone, existing, target
        )
        (result,) = desired.records
        return record, result, existing.changes(desired, target)

    @with_managed_by()
    def test_unmanaged(self):
        for octodns in UNMANAGED:
            record, result, changes = self._process(octodns)
            self.assertIs(record, result)
            self.assertEqual([], changes)

        for octodns in ({}, {'included': ['test']}, {'excluded': ['other']}):
            _, result, changes = self._process(octodns)
            self.assertEqual('CNAME', result._type)
            self.assertEqual('www.unit.tests.cdn.cloudflare.net.', result.value)
            self.assertEqual([result], [c.record for c in changes])

    @without_managed_by()
    def test_unmanaged_old_octodns(self):
        for octodns in UNMANAGED:
            _, result, changes = self._process(octodns)
            self.assertEqual('CNAME', result._type)
            self.assertEqual([result], [c.record for c in changes])
