# ChainGuard — Web3 Security Platform

## Overview

Smart contract security auditing and blockchain monitoring platform. Automated vulnerability detection, real-time DeFi monitoring, and security scoring for Web3 projects.

**Positioning:** Demonstrates blockchain security expertise, static analysis, and real-time threat detection in DeFi.

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         BLOCKCHAIN NETWORKS                              │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐      │
│  │Ethereum │  │ BSC     │  │Polygon  │  │Arbitrum │  │ Base    │      │
│  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘      │
└───────┼────────────┼────────────┼────────────┼────────────┼────────────┘
        │            │            │            │            │
        └────────────┴────────────┴─────┬──────┴────────────┘
                                        │
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      CHAIN INDEXER LAYER                                 │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                     Multi-Chain Listener                          │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │  │
│  │  │  Block      │  │  Event      │  │  Mempool    │              │  │
│  │  │  Processor  │  │  Decoder    │  │  Monitor    │              │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘              │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────┬───────────────────────────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              │                       │                       │
              ▼                       ▼                       ▼
┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
│  CONTRACT ANALYZER  │  │   THREAT MONITOR    │  │   AUDIT SERVICE     │
│                     │  │                     │  │                     │
│  • Static analysis  │  │  • Rug pull detect  │  │  • Manual audits    │
│  • Pattern matching │  │  • Flash loan track │  │  • Report gen       │
│  • Vuln detection   │  │  • Whale watching   │  │  • Findings mgmt    │
│  • Gas optimization │  │  • MEV detection    │  │  • Remediation      │
└──────────┬──────────┘  └──────────┬──────────┘  └──────────┬──────────┘
           │                        │                        │
           └────────────────────────┼────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         EVENT BUS (Kafka)                                │
│                                                                          │
│  contract.deployed │ vuln.detected │ threat.alert │ audit.completed     │
│  tx.suspicious │ rug.warning │ score.updated │ report.generated         │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
              ┌─────────────────────┼─────────────────────┐
              │                     │                     │
              ▼                     ▼                     ▼
┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
│    PostgreSQL       │  │   TimescaleDB       │  │   ElasticSearch     │
│                     │  │                     │  │                     │
│  • Contracts        │  │  • Price feeds      │  │  • Audit logs       │
│  • Audits           │  │  • TVL metrics      │  │  • Search index     │
│  • Findings         │  │  • Gas history      │  │  • Analytics        │
│  • Users            │  │  • Activity metrics │  │  • Alerts           │
└─────────────────────┘  └─────────────────────┘  └─────────────────────┘
```

---

## Core Services

### 1. Contract Analyzer (Rust)

High-performance static analysis engine for Solidity/Vyper contracts.

```rust
// analyzer/src/engine.rs

use ethers::types::Bytes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub contract_address: String,
    pub findings: Vec<Finding>,
    pub security_score: u8,
    pub gas_analysis: GasAnalysis,
    pub complexity_metrics: ComplexityMetrics,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub category: VulnerabilityCategory,
    pub title: String,
    pub description: String,
    pub location: CodeLocation,
    pub recommendation: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VulnerabilityCategory {
    Reentrancy,
    IntegerOverflow,
    AccessControl,
    Frontrunning,
    OracleManipulation,
    FlashLoanAttack,
    Centralization,
    RugPullRisk,
    GasOptimization,
    CodeQuality,
}

pub struct ContractAnalyzer {
    detectors: Vec<Box<dyn Detector>>,
    cache: Arc<RwLock<LruCache<String, AnalysisResult>>>,
}

impl ContractAnalyzer {
    pub fn new() -> Self {
        let detectors: Vec<Box<dyn Detector>> = vec![
            Box::new(ReentrancyDetector::new()),
            Box::new(IntegerOverflowDetector::new()),
            Box::new(AccessControlDetector::new()),
            Box::new(OracleManipulationDetector::new()),
            Box::new(RugPullDetector::new()),
            Box::new(FlashLoanDetector::new()),
            Box::new(CentralizationDetector::new()),
            Box::new(GasOptimizer::new()),
        ];
        
        Self {
            detectors,
            cache: Arc::new(RwLock::new(LruCache::new(1000))),
        }
    }
    
    pub async fn analyze(&self, bytecode: &Bytes, source: Option<&str>) -> Result<AnalysisResult> {
        let contract_hash = self.hash_contract(bytecode);
        
        // Check cache
        if let Some(cached) = self.cache.read().await.get(&contract_hash) {
            return Ok(cached.clone());
        }
        
        // Decompile bytecode
        let cfg = self.build_control_flow_graph(bytecode)?;
        let data_flow = self.analyze_data_flow(&cfg)?;
        
        // Run all detectors
        let mut findings = Vec::new();
        for detector in &self.detectors {
            let detector_findings = detector.detect(&cfg, &data_flow, source).await?;
            findings.extend(detector_findings);
        }
        
        // Calculate security score
        let security_score = self.calculate_score(&findings);
        
        let result = AnalysisResult {
            contract_address: contract_hash.clone(),
            findings,
            security_score,
            gas_analysis: self.analyze_gas(&cfg),
            complexity_metrics: self.calculate_complexity(&cfg),
            timestamp: chrono::Utc::now().timestamp() as u64,
        };
        
        // Cache result
        self.cache.write().await.put(contract_hash, result.clone());
        
        Ok(result)
    }
    
    fn calculate_score(&self, findings: &[Finding]) -> u8 {
        let mut score: i32 = 100;
        
        for finding in findings {
            match finding.severity {
                Severity::Critical => score -= 30,
                Severity::High => score -= 20,
                Severity::Medium => score -= 10,
                Severity::Low => score -= 5,
                Severity::Informational => score -= 1,
            }
        }
        
        score.max(0).min(100) as u8
    }
}

// Reentrancy detector implementation
pub struct ReentrancyDetector;

impl Detector for ReentrancyDetector {
    async fn detect(
        &self,
        cfg: &ControlFlowGraph,
        data_flow: &DataFlowAnalysis,
        source: Option<&str>,
    ) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        
        // Find external calls followed by state changes
        for function in &cfg.functions {
            let external_calls = self.find_external_calls(function);
            let state_changes = self.find_state_changes(function);
            
            for call in &external_calls {
                for change in &state_changes {
                    if change.instruction_index > call.instruction_index {
                        // State change after external call - potential reentrancy
                        if !self.has_reentrancy_guard(function, call) {
                            findings.push(Finding {
                                id: format!("REENTRANCY-{}", function.selector),
                                severity: Severity::High,
                                category: VulnerabilityCategory::Reentrancy,
                                title: "Potential Reentrancy Vulnerability".to_string(),
                                description: format!(
                                    "Function {} performs state changes after external call",
                                    function.name.as_deref().unwrap_or("unknown")
                                ),
                                location: CodeLocation {
                                    function: function.name.clone(),
                                    line: call.source_line,
                                    instruction: call.instruction_index,
                                },
                                recommendation: "Use checks-effects-interactions pattern or ReentrancyGuard".to_string(),
                                references: vec![
                                    "https://consensys.github.io/smart-contract-best-practices/attacks/reentrancy/".to_string()
                                ],
                            });
                        }
                    }
                }
            }
        }
        
        Ok(findings)
    }
}
```

### 2. Threat Monitor (Python)

Real-time blockchain monitoring for DeFi threats.

```python
# monitor/threat_monitor.py

from dataclasses import dataclass
from enum import Enum
from web3 import Web3
from typing import List, Optional
import asyncio

class ThreatType(Enum):
    RUG_PULL = "rug_pull"
    FLASH_LOAN_ATTACK = "flash_loan_attack"
    ORACLE_MANIPULATION = "oracle_manipulation"
    WHALE_DUMP = "whale_dump"
    MEV_SANDWICH = "mev_sandwich"
    GOVERNANCE_ATTACK = "governance_attack"
    INFINITE_MINT = "infinite_mint"

@dataclass
class ThreatAlert:
    id: str
    type: ThreatType
    severity: str
    chain: str
    contract_address: str
    transaction_hash: Optional[str]
    description: str
    evidence: dict
    timestamp: int
    recommended_action: str

class ThreatMonitor:
    def __init__(self, config: dict):
        self.chains = self._init_chains(config["chains"])
        self.kafka_producer = KafkaProducer(config["kafka"])
        self.detectors = [
            RugPullDetector(),
            FlashLoanDetector(),
            OracleManipulationDetector(),
            WhaleDetector(),
            MEVDetector(),
        ]
        
    async def start(self):
        """Start monitoring all chains."""
        tasks = []
        for chain_name, chain in self.chains.items():
            tasks.append(self._monitor_chain(chain_name, chain))
        await asyncio.gather(*tasks)
        
    async def _monitor_chain(self, chain_name: str, chain: ChainConnection):
        """Monitor a single chain for threats."""
        async for block in chain.stream_blocks():
            await self._process_block(chain_name, block)
            
    async def _process_block(self, chain_name: str, block: dict):
        """Process a block for threats."""
        for tx in block["transactions"]:
            # Run all detectors
            for detector in self.detectors:
                alerts = await detector.analyze(chain_name, tx)
                for alert in alerts:
                    await self._emit_alert(alert)
                    
    async def _emit_alert(self, alert: ThreatAlert):
        """Emit alert to Kafka and notification systems."""
        await self.kafka_producer.send(
            "chainguard.threats.detected",
            alert.dict()
        )

class RugPullDetector:
    """Detect potential rug pulls and exit scams."""
    
    SUSPICIOUS_PATTERNS = [
        "removeLiquidity",
        "withdrawAll", 
        "emergencyWithdraw",
        "setFee",
        "pause",
        "blacklist",
    ]
    
    async def analyze(self, chain: str, tx: dict) -> List[ThreatAlert]:
        alerts = []
        
        # Check for large liquidity removals
        if self._is_liquidity_removal(tx):
            pool_info = await self._get_pool_info(tx["to"])
            removal_percent = self._calculate_removal_percent(tx, pool_info)
            
            if removal_percent > 50:
                alerts.append(ThreatAlert(
                    id=f"RUG-{tx['hash'][:16]}",
                    type=ThreatType.RUG_PULL,
                    severity="critical" if removal_percent > 80 else "high",
                    chain=chain,
                    contract_address=tx["to"],
                    transaction_hash=tx["hash"],
                    description=f"Large liquidity removal detected: {removal_percent:.1f}%",
                    evidence={
                        "removal_percent": removal_percent,
                        "amount_usd": self._estimate_usd_value(tx),
                        "pool_address": tx["to"],
                        "remover": tx["from"],
                    },
                    timestamp=int(time.time()),
                    recommended_action="Exit positions immediately if holding this token",
                ))
                
        # Check for ownership transfers to suspicious addresses
        if self._is_ownership_change(tx):
            new_owner = self._extract_new_owner(tx)
            if self._is_suspicious_address(new_owner):
                alerts.append(ThreatAlert(
                    id=f"RUG-OWNER-{tx['hash'][:16]}",
                    type=ThreatType.RUG_PULL,
                    severity="high",
                    chain=chain,
                    contract_address=tx["to"],
                    transaction_hash=tx["hash"],
                    description="Ownership transferred to suspicious address",
                    evidence={
                        "old_owner": tx["from"],
                        "new_owner": new_owner,
                        "suspicious_reason": self._get_suspicion_reason(new_owner),
                    },
                    timestamp=int(time.time()),
                    recommended_action="Monitor for further suspicious activity",
                ))
                
        return alerts

class FlashLoanDetector:
    """Detect flash loan attacks."""
    
    FLASH_LOAN_PROVIDERS = [
        "0x7d2768dE32b0b80b7a3454c06BdAc94A69DDc7A9",  # Aave V2
        "0x398eC7346DcD622eDc5ae82352F02bE94C62d119",  # Aave V1
        "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",  # Uniswap V2 Factory
    ]
    
    async def analyze(self, chain: str, tx: dict) -> List[ThreatAlert]:
        alerts = []
        
        # Check if transaction involves flash loan
        if not self._involves_flash_loan(tx):
            return alerts
            
        # Analyze the transaction trace
        trace = await self._get_transaction_trace(tx["hash"])
        
        # Look for price manipulation patterns
        price_impact = self._calculate_price_impact(trace)
        profit = self._calculate_profit(trace)
        
        if price_impact > 10 and profit > 10000:  # >10% price impact, >$10k profit
            alerts.append(ThreatAlert(
                id=f"FLASH-{tx['hash'][:16]}",
                type=ThreatType.FLASH_LOAN_ATTACK,
                severity="critical",
                chain=chain,
                contract_address=tx["to"],
                transaction_hash=tx["hash"],
                description=f"Flash loan attack detected with ${profit:,.0f} profit",
                evidence={
                    "flash_loan_amount": self._get_flash_loan_amount(trace),
                    "price_impact_percent": price_impact,
                    "profit_usd": profit,
                    "affected_protocols": self._get_affected_protocols(trace),
                    "attack_vector": self._identify_attack_vector(trace),
                },
                timestamp=int(time.time()),
                recommended_action="Check if your protocol was affected",
            ))
            
        return alerts
```

### 3. Audit Service (Python/FastAPI)

Manages security audits, findings, and reports.

```python
# audit/service.py

from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import List, Optional
from enum import Enum

class AuditStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    REVIEW = "review"
    COMPLETED = "completed"

class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

class CreateAuditRequest(BaseModel):
    contract_address: str
    chain: str
    source_code_url: Optional[str]
    scope: List[str]
    client_name: str
    client_email: str

class Finding(BaseModel):
    id: str
    title: str
    severity: FindingSeverity
    category: str
    description: str
    location: str
    impact: str
    recommendation: str
    status: str = "open"
    
class Audit(BaseModel):
    id: str
    contract_address: str
    chain: str
    status: AuditStatus
    security_score: Optional[int]
    findings: List[Finding]
    created_at: str
    completed_at: Optional[str]
    auditor: Optional[str]

app = FastAPI(title="ChainGuard Audit Service")

@app.post("/v1/audits", response_model=Audit)
async def create_audit(
    request: CreateAuditRequest,
    current_user: User = Depends(get_current_user)
):
    """Create a new security audit."""
    
    # Verify contract exists
    contract = await verify_contract(request.contract_address, request.chain)
    if not contract:
        raise HTTPException(404, "Contract not found on specified chain")
    
    # Create audit record
    audit = Audit(
        id=generate_audit_id(),
        contract_address=request.contract_address,
        chain=request.chain,
        status=AuditStatus.PENDING,
        security_score=None,
        findings=[],
        created_at=datetime.utcnow().isoformat(),
        completed_at=None,
        auditor=None,
    )
    
    await db.audits.insert_one(audit.dict())
    
    # Trigger automated analysis
    await kafka.send("chainguard.audits.created", {
        "audit_id": audit.id,
        "contract_address": request.contract_address,
        "chain": request.chain,
    })
    
    return audit

@app.get("/v1/audits/{audit_id}", response_model=Audit)
async def get_audit(audit_id: str):
    """Get audit details."""
    audit = await db.audits.find_one({"id": audit_id})
    if not audit:
        raise HTTPException(404, "Audit not found")
    return Audit(**audit)

@app.post("/v1/audits/{audit_id}/findings", response_model=Finding)
async def add_finding(
    audit_id: str,
    finding: Finding,
    current_user: User = Depends(get_current_auditor)
):
    """Add a finding to an audit."""
    audit = await db.audits.find_one({"id": audit_id})
    if not audit:
        raise HTTPException(404, "Audit not found")
        
    if audit["status"] == AuditStatus.COMPLETED:
        raise HTTPException(400, "Cannot add findings to completed audit")
    
    finding.id = generate_finding_id()
    
    await db.audits.update_one(
        {"id": audit_id},
        {"$push": {"findings": finding.dict()}}
    )
    
    # Update security score
    await recalculate_security_score(audit_id)
    
    return finding

@app.post("/v1/audits/{audit_id}/complete")
async def complete_audit(
    audit_id: str,
    current_user: User = Depends(get_current_auditor)
):
    """Mark audit as complete and generate report."""
    audit = await db.audits.find_one({"id": audit_id})
    if not audit:
        raise HTTPException(404, "Audit not found")
    
    # Generate PDF report
    report = await generate_audit_report(audit)
    
    # Upload to S3
    report_url = await upload_report(report, audit_id)
    
    # Update audit
    await db.audits.update_one(
        {"id": audit_id},
        {
            "$set": {
                "status": AuditStatus.COMPLETED,
                "completed_at": datetime.utcnow().isoformat(),
                "report_url": report_url,
            }
        }
    )
    
    # Emit event
    await kafka.send("chainguard.audits.completed", {
        "audit_id": audit_id,
        "security_score": audit["security_score"],
        "findings_count": len(audit["findings"]),
    })
    
    return {"status": "completed", "report_url": report_url}

@app.get("/v1/contracts/{address}/score")
async def get_security_score(address: str, chain: str = "ethereum"):
    """Get security score for a contract."""
    
    # Check for existing audit
    audit = await db.audits.find_one({
        "contract_address": address.lower(),
        "chain": chain,
        "status": AuditStatus.COMPLETED,
    })
    
    if audit:
        return {
            "address": address,
            "chain": chain,
            "score": audit["security_score"],
            "audit_id": audit["id"],
            "audited_at": audit["completed_at"],
            "findings_summary": summarize_findings(audit["findings"]),
        }
    
    # Run quick automated analysis
    result = await analyzer.quick_scan(address, chain)
    
    return {
        "address": address,
        "chain": chain,
        "score": result.security_score,
        "audit_id": None,
        "automated_scan": True,
        "findings_summary": summarize_findings(result.findings),
    }
```

---

## Database Schema

```sql
-- ChainGuard database schema

-- Contracts
CREATE TABLE contracts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    address VARCHAR(42) NOT NULL,
    chain VARCHAR(50) NOT NULL,
    name VARCHAR(255),
    symbol VARCHAR(20),
    verified BOOLEAN DEFAULT false,
    source_code TEXT,
    bytecode TEXT,
    abi JSONB,
    compiler_version VARCHAR(50),
    deployed_at TIMESTAMP WITH TIME ZONE,
    deployer VARCHAR(42),
    security_score INTEGER,
    last_scanned_at TIMESTAMP WITH TIME ZONE,
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(address, chain)
);

CREATE INDEX idx_contracts_chain ON contracts(chain);
CREATE INDEX idx_contracts_score ON contracts(security_score);

-- Audits
CREATE TABLE audits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    contract_id UUID REFERENCES contracts(id),
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    audit_type VARCHAR(50) NOT NULL, -- 'automated', 'manual', 'full'
    security_score INTEGER,
    scope TEXT[],
    client_name VARCHAR(255),
    client_email VARCHAR(255),
    auditor_id UUID REFERENCES users(id),
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    report_url TEXT,
    report_hash VARCHAR(64), -- IPFS hash for immutability
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_audits_status ON audits(status);
CREATE INDEX idx_audits_contract ON audits(contract_id);

-- Findings
CREATE TABLE findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    audit_id UUID REFERENCES audits(id),
    title VARCHAR(500) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    category VARCHAR(100) NOT NULL,
    description TEXT NOT NULL,
    location TEXT,
    impact TEXT,
    recommendation TEXT,
    status VARCHAR(20) DEFAULT 'open',
    resolved_at TIMESTAMP WITH TIME ZONE,
    resolution_notes TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_findings_audit ON findings(audit_id);
CREATE INDEX idx_findings_severity ON findings(severity);

-- Threat Alerts
CREATE TABLE threat_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    chain VARCHAR(50) NOT NULL,
    contract_address VARCHAR(42),
    transaction_hash VARCHAR(66),
    description TEXT NOT NULL,
    evidence JSONB NOT NULL,
    status VARCHAR(20) DEFAULT 'open',
    acknowledged_by UUID REFERENCES users(id),
    acknowledged_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_alerts_chain ON threat_alerts(chain);
CREATE INDEX idx_alerts_type ON threat_alerts(type);
CREATE INDEX idx_alerts_created ON threat_alerts(created_at);

-- Watchlist
CREATE TABLE watchlist (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id),
    contract_address VARCHAR(42) NOT NULL,
    chain VARCHAR(50) NOT NULL,
    alert_threshold INTEGER DEFAULT 70,
    notify_on_score_change BOOLEAN DEFAULT true,
    notify_on_threat BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(user_id, contract_address, chain)
);
```

---

## Kafka Topics

```yaml
topics:
  # Contract events
  - name: chainguard.contracts.deployed
    partitions: 12
    replication: 3
    retention: 30d
    
  - name: chainguard.contracts.verified
    partitions: 6
    replication: 3
    
  # Analysis events
  - name: chainguard.analysis.requested
    partitions: 12
    replication: 3
    
  - name: chainguard.analysis.completed
    partitions: 12
    replication: 3
    retention: 90d
    
  # Threat events
  - name: chainguard.threats.detected
    partitions: 12
    replication: 3
    retention: 365d
    
  - name: chainguard.threats.acknowledged
    partitions: 6
    replication: 3
    
  # Audit events
  - name: chainguard.audits.created
    partitions: 6
    replication: 3
    
  - name: chainguard.audits.completed
    partitions: 6
    replication: 3
    retention: 365d
    
  # Score events
  - name: chainguard.scores.updated
    partitions: 12
    replication: 3
    retention: 30d
```

---

## Directory Structure

```
chainguard/
├── analyzer/                    # Rust static analyzer
│   ├── src/
│   │   ├── engine.rs
│   │   ├── detectors/
│   │   │   ├── reentrancy.rs
│   │   │   ├── overflow.rs
│   │   │   ├── access_control.rs
│   │   │   └── ...
│   │   ├── decompiler/
│   │   └── lib.rs
│   ├── Cargo.toml
│   └── Dockerfile
├── monitor/                     # Python threat monitor
│   ├── threat_monitor.py
│   ├── detectors/
│   │   ├── rug_pull.py
│   │   ├── flash_loan.py
│   │   └── mev.py
│   ├── chains/
│   └── requirements.txt
├── audit-service/               # FastAPI audit service
│   ├── app/
│   │   ├── main.py
│   │   ├── routers/
│   │   ├── models/
│   │   └── services/
│   ├── requirements.txt
│   └── Dockerfile
├── dashboard/                   # Next.js frontend
│   ├── src/
│   │   ├── app/
│   │   ├── components/
│   │   └── lib/
│   └── package.json
├── contracts/                   # Example contracts
│   ├── vulnerable/
│   └── secure/
├── deployments/
│   ├── kubernetes/
│   └── terraform/
└── README.md
```
