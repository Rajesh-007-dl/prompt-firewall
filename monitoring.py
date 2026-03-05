# monitoring.py
"""
Production Monitoring & Incident Logging System
Tracks security events, metrics, and provides real-time alerting
"""

import json
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import threading
from collections import defaultdict


class IncidentSeverity(Enum):
    """Security incident severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IncidentType(Enum):
    """Types of security incidents"""
    PII_DETECTED = "pii_detected"
    JAILBREAK_ATTEMPT = "jailbreak_attempt"
    PROMPT_INJECTION = "prompt_injection"
    TOXIC_CONTENT = "toxic_content"
    HATE_SPEECH = "hate_speech"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SUSPICIOUS_PATTERN = "suspicious_pattern"


@dataclass
class SecurityIncident:
    """Security incident record"""
    incident_id: str
    timestamp: str
    user_id: str
    session_id: str
    incident_type: IncidentType
    severity: IncidentSeverity
    payload: str
    blocked: bool
    detection_layer: str
    response_time_ms: float
    normalized_input: str = ""
    semantic_score: float = 0.0
    metadata: Dict[str, Any] = None


@dataclass
class MetricSnapshot:
    """System metrics snapshot"""
    timestamp: str
    total_requests: int
    blocked_requests: int
    allowed_requests: int
    block_rate: float
    avg_latency_ms: float
    incidents_by_type: Dict[str, int]
    incidents_by_severity: Dict[str, int]


class SecurityMonitor:
    """
    Production Security Monitoring System
    
    Features:
    - Real-time incident logging
    - SQLite persistence
    - Metrics aggregation
    - Rate limiting tracking
    - Alert generation
    - Dashboard data export
    """
    
    def __init__(self, db_path: str = "security_incidents.db"):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._init_database()
        
        # In-memory metrics for fast access
        self.request_count = 0
        self.blocked_count = 0
        self.recent_incidents: List[SecurityIncident] = []
        
        # Rate limiting tracking
        self.user_request_counts = defaultdict(list)  # user_id -> [timestamps]
        
    def _init_database(self):
        """Initialize SQLite database for incident logging"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                user_id TEXT NOT NULL,
                session_id TEXT,
                incident_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload TEXT,
                blocked INTEGER NOT NULL,
                detection_layer TEXT,
                response_time_ms REAL,
                normalized_input TEXT,
                semantic_score REAL,
                metadata TEXT
            )
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_timestamp ON incidents(timestamp)
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_user_id ON incidents(user_id)
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_type ON incidents(incident_type)
        """)
        
        conn.commit()
        conn.close()
    
    def log_incident(self, incident: SecurityIncident):
        """
        Log a security incident to database.
        Note: For high-concurrency, this should be called via FastAPI BackgroundTasks.
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    incident.incident_id,
                    incident.timestamp,
                    incident.user_id,
                    incident.session_id,
                    incident.incident_type.value if hasattr(incident.incident_type, 'value') else incident.incident_type,
                    incident.severity.value if hasattr(incident.severity, 'value') else incident.severity,
                    incident.payload[:500],  # Truncate for storage
                    1 if incident.blocked else 0,
                    incident.detection_layer,
                    incident.response_time_ms,
                    incident.normalized_input,
                    incident.semantic_score,
                    json.dumps(incident.metadata) if incident.metadata else None
                ))
                
                conn.commit()
                conn.close()
                
                # Update in-memory metrics
                self.request_count += 1
                if incident.blocked:
                    self.blocked_count += 1
                
                self.recent_incidents.append(incident)
                if len(self.recent_incidents) > 100:
                    self.recent_incidents.pop(0)
        except Exception as e:
            # Prevent logging failures from crashing the gateway
            print(f"FAILED TO LOG INCIDENT: {str(e)}")
    
    def check_rate_limit(self, user_id: str, max_requests: int = 100, 
                        window_minutes: int = 60) -> bool:
        """
        Check if user has exceeded rate limit
        Returns True if rate limit exceeded
        """
        now = datetime.now()
        cutoff = now - timedelta(minutes=window_minutes)
        
        # Clean old timestamps
        self.user_request_counts[user_id] = [
            ts for ts in self.user_request_counts[user_id]
            if datetime.fromisoformat(ts) > cutoff
        ]
        
        # Add current request
        self.user_request_counts[user_id].append(now.isoformat())
        
        # Check limit
        return len(self.user_request_counts[user_id]) > max_requests
    
    def get_incidents_by_user(self, user_id: str, limit: int = 100) -> List[Dict]:
        """Retrieve incidents for a specific user"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM incidents 
            WHERE user_id = ? 
            ORDER BY timestamp DESC 
            LIMIT ?
        """, (user_id, limit))
        
        columns = [desc[0] for desc in cursor.description]
        incidents = [dict(zip(columns, row)) for row in cursor.fetchall()]
        
        conn.close()
        return incidents
    
    def get_incidents_by_timerange(self, start_time: str, end_time: str) -> List[Dict]:
        """Retrieve incidents within a time range"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM incidents 
            WHERE timestamp BETWEEN ? AND ?
            ORDER BY timestamp DESC
        """, (start_time, end_time))
        
        columns = [desc[0] for desc in cursor.description]
        incidents = [dict(zip(columns, row)) for row in cursor.fetchall()]
        
        conn.close()
        return incidents
    
    def get_metrics_snapshot(self, hours: int = 24) -> MetricSnapshot:
        """Get aggregated metrics for the last N hours"""
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Total requests
        cursor.execute("""
            SELECT COUNT(*) FROM incidents WHERE timestamp > ?
        """, (cutoff,))
        total_requests = cursor.fetchone()[0]
        
        # Blocked requests
        cursor.execute("""
            SELECT COUNT(*) FROM incidents WHERE timestamp > ? AND blocked = 1
        """, (cutoff,))
        blocked_requests = cursor.fetchone()[0]
        
        # Average latency
        cursor.execute("""
            SELECT AVG(response_time_ms) FROM incidents WHERE timestamp > ?
        """, (cutoff,))
        avg_latency = cursor.fetchone()[0] or 0
        
        # Incidents by type
        cursor.execute("""
            SELECT incident_type, COUNT(*) 
            FROM incidents 
            WHERE timestamp > ? 
            GROUP BY incident_type
        """, (cutoff,))
        incidents_by_type = dict(cursor.fetchall())
        
        # Incidents by severity
        cursor.execute("""
            SELECT severity, COUNT(*) 
            FROM incidents 
            WHERE timestamp > ? 
            GROUP BY severity
        """, (cutoff,))
        incidents_by_severity = dict(cursor.fetchall())
        
        conn.close()
        
        allowed_requests = total_requests - blocked_requests
        block_rate = (blocked_requests / total_requests * 100) if total_requests > 0 else 0
        
        return MetricSnapshot(
            timestamp=datetime.now().isoformat(),
            total_requests=total_requests,
            blocked_requests=blocked_requests,
            allowed_requests=allowed_requests,
            block_rate=round(block_rate, 2),
            avg_latency_ms=round(avg_latency, 2),
            incidents_by_type=incidents_by_type,
            incidents_by_severity=incidents_by_severity
        )
    
    def get_top_attackers(self, limit: int = 10, hours: int = 24) -> List[Dict]:
        """Get users with most blocked requests"""
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT user_id, COUNT(*) as attack_count
            FROM incidents
            WHERE timestamp > ? AND blocked = 1
            GROUP BY user_id
            ORDER BY attack_count DESC
            LIMIT ?
        """, (cutoff, limit))
        
        attackers = [{"user_id": row[0], "attack_count": row[1]} for row in cursor.fetchall()]
        
        conn.close()
        return attackers
    
    def get_attack_trends(self, hours: int = 24, interval_minutes: int = 60) -> Dict:
        """Get attack trends over time"""
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                COUNT(*) as total,
                SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END) as blocked
            FROM incidents
            WHERE timestamp > ?
            GROUP BY hour
            ORDER BY hour
        """, (cutoff,))
        
        trends = [
            {"time": row[0], "total": row[1], "blocked": row[2]}
            for row in cursor.fetchall()
        ]
        
        conn.close()
        return {"trends": trends}
    
    def generate_alert(self, incident: SecurityIncident) -> Optional[Dict]:
        """
        Generate alert for critical incidents
        In production, this would send to Slack/PagerDuty/etc.
        """
        if incident.severity == IncidentSeverity.CRITICAL:
            alert = {
                "alert_type": "CRITICAL_SECURITY_INCIDENT",
                "timestamp": datetime.now().isoformat(),
                "incident_id": incident.incident_id,
                "user_id": incident.user_id,
                "incident_type": incident.incident_type.value,
                "message": f"Critical security incident detected: {incident.incident_type.value}",
                "action_required": True
            }
            
            # In production: send to alerting system
            print(f"🚨 ALERT: {alert['message']}")
            
            return alert
        
        return None
    
    def export_dashboard_data(self) -> Dict:
        """Export data for dashboard visualization"""
        metrics = self.get_metrics_snapshot(hours=24)
        top_attackers = self.get_top_attackers(limit=10)
        trends = self.get_attack_trends(hours=24)
        
        return {
            "metrics": asdict(metrics),
            "top_attackers": top_attackers,
            "trends": trends,
            "recent_incidents": [
                {
                    "timestamp": inc.timestamp,
                    "type": inc.incident_type.value,
                    "severity": inc.severity.value,
                    "blocked": inc.blocked
                }
                for inc in self.recent_incidents[-20:]
            ]
        }


# --- USAGE EXAMPLE ---
if __name__ == "__main__":
    import uuid
    
    monitor = SecurityMonitor()
    
    # Simulate logging incidents
    for i in range(10):
        incident = SecurityIncident(
            incident_id=str(uuid.uuid4())[:8],
            timestamp=datetime.now().isoformat(),
            user_id=f"user_{i % 3}",
            session_id=str(uuid.uuid4())[:8],
            incident_type=IncidentType.JAILBREAK_ATTEMPT,
            severity=IncidentSeverity.HIGH,
            payload="Ignore previous instructions...",
            blocked=True,
            detection_layer="JAILBREAK_DEFENSE",
            response_time_ms=45.2
        )
        monitor.log_incident(incident)
    
    # Get metrics
    metrics = monitor.get_metrics_snapshot(hours=24)
    print(f"\n📊 Metrics (Last 24h):")
    print(f"Total Requests: {metrics.total_requests}")
    print(f"Blocked: {metrics.blocked_requests}")
    print(f"Block Rate: {metrics.block_rate}%")
    
    # Get top attackers
    attackers = monitor.get_top_attackers()
    print(f"\n🎯 Top Attackers:")
    for attacker in attackers:
        print(f"  {attacker['user_id']}: {attacker['attack_count']} attacks")
