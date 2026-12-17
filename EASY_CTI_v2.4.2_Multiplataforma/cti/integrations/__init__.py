from .connectors import VirusTotal, AbuseIPDB, OTX, URLScan, HybridAnalysis, MalwareBazaar, ShodanAPI, ShodanInternetDB, NVD
from .extra import ThreatFox, URLhaus, FeodoTracker, DShield, CVEOrg, CveNow

CONNECTORS = [VirusTotal, AbuseIPDB, OTX, URLScan, HybridAnalysis, MalwareBazaar, ThreatFox, URLhaus, FeodoTracker,
              DShield, ShodanAPI, ShodanInternetDB, NVD, CVEOrg, CveNow]

def run_all(ioc):
    return {connector.name: connector().safe_lookup(ioc) for connector in CONNECTORS}
