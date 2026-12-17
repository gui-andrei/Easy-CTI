import json
import pytest
from cti.correlation import correlate, parse_events

def test_correlates_nested_fields():
    events=[{"source":"wazuh","nested":{"message":"DNS example[.]com from 8.8.8.8"}}]
    got=correlate(["example.com","8.8.8.8"],events)
    assert len(got)==2 and {x["indicator"]["value"] for x in got}=={"example.com","8.8.8.8"}

def test_no_substring_false_positive(): assert correlate(["1.2.3.4"],[{"x":"11.2.3.45"}])==[]
def test_ipv6_scalar(): assert len(correlate(["2001:db8::1"],[{"ip":"2001:db8::1"}]))==1
def test_parse_json(): assert parse_events("x.json", b'[{"a":1}]')==[{"a":1}]
def test_parse_wrapped_json(): assert parse_events("x.json", b'{"events":[{"a":1}]}')==[{"a":1}]
def test_parse_csv(): assert parse_events("x.csv", b'a,b\n1,2\n')==[{"a":"1","b":"2"}]
def test_size_limit():
    with pytest.raises(ValueError): parse_events("x.csv", b"123", 2)
def test_format_limit():
    with pytest.raises(ValueError): parse_events("x.txt", b"x")
