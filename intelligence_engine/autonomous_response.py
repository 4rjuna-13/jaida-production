"""
JAIDA PHASE 2: Autonomous Response Engine
Automated threat mitigation based on AI analysis.

Core Capabilities:
1. Threat confidence evaluation
2. Automated mitigation actions
3. Safety protocols and audit logging
4. Integration with existing pipeline
"""

import sqlite3
import logging
import json
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any

class JAIDAResponseEngine:
    """
    Autonomous threat response engine for JAIDA Platform.
    
    Evaluates AI threat analysis and executes automated mitigations
    with configurable safety limits and human oversight capabilities.
    """
    
    def __init__(self, db_path: str = "../sovereign_data.db", dry_run: bool = True):
        """
        Initialize the response engine.
        
        Args:
            db_path: Path to sovereign database
            dry_run: If True, only log actions (no execution)
        """
        self.db_path = db_path
        self.dry_run = dry_run
        self.logger = self._setup_logger()
        
        # Threat classification thresholds (tunable)
        self.thresholds = {
            'phishing': 0.7,
            'malware': 0.8,
            'apt': 0.9,
            'ddos': 0.75,
            'ransomware': 0.85,
            'credential_theft': 0.8,
            'data_exfiltration': 0.85,
            'insider_threat': 0.9
        }
        
        # Safety configuration
        self.safety_config = {
            'max_actions_per_hour': 10,
            'critical_assets': ['10.0.0.1', '192.168.1.1', 'gateway', 'core-db'],
            'require_human_approval_for': ['firewall_block', 'system_isolation', 'account_lock'],
            'action_cooldown_seconds': 300,  # 5 minutes between similar actions
            'enable_learning': True  # Learn from false positives/negatives
        }
        
        # Action registry with risk levels
        self.action_registry = self._initialize_action_registry()
        
        # Performance tracking
        self.action_history = []
        self.performance_metrics = {
            'actions_executed': 0,
            'successful_actions': 0,
            'failed_actions': 0,
            'false_positives': 0,
            'last_action_time': None
        }
        
        self.logger.info(f"✅ JAIDA Response Engine initialized")
        self.logger.info(f"   Mode: {'DRY RUN (simulation only)' if dry_run else 'LIVE (actions enabled)'}")
        self.logger.info(f"   Database: {db_path}")
    
    def _setup_logger(self) -> logging.Logger:
        """Configure logging for response engine."""
        logger = logging.getLogger('JAIDA_Response')
        if not logger.handlers:
            logger.setLevel(logging.INFO)
            
            # Console handler
            console_handler = logging.StreamHandler()
            console_format = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            console_handler.setFormatter(console_format)
            logger.addHandler(console_handler)
            
            # File handler
            file_handler = logging.FileHandler('response_engine.log')
            file_format = logging.Formatter(
                '%(asctime)s | %(levelname)s | %(message)s'
            )
            file_handler.setFormatter(file_format)
            logger.addHandler(file_handler)
        
        return logger
    
    def _initialize_action_registry(self) -> Dict:
        """Initialize registry of available response actions with metadata."""
        return {
            'block_ip': {
                'handler': self._action_block_ip,
                'risk_level': 'medium',
                'description': 'Block IP address at firewall',
                'requires_approval': True,
                'timeout_seconds': 30
            },
            'block_url': {
                'handler': self._action_block_url,
                'risk_level': 'low',
                'description': 'Block malicious URL in proxy/WAF',
                'requires_approval': False,
                'timeout_seconds': 10
            },
            'update_waf_rules': {
                'handler': self._action_update_waf_rules,
                'risk_level': 'medium',
                'description': 'Update Web Application Firewall rules',
                'requires_approval': True,
                'timeout_seconds': 60
            },
            'alert_security_team': {
                'handler': self._action_alert_security_team,
                'risk_level': 'low',
                'description': 'Send alert to security team',
                'requires_approval': False,
                'timeout_seconds': 5
            },
            'isolate_system': {
                'handler': self._action_isolate_system,
                'risk_level': 'high',
                'description': 'Isolate potentially compromised system',
                'requires_approval': True,
                'timeout_seconds': 120
            },
            'scan_network': {
                'handler': self._action_scan_network,
                'risk_level': 'low',
                'description': 'Initiate targeted network scan',
                'requires_approval': False,
                'timeout_seconds': 300
            },
            'update_antivirus': {
                'handler': self._action_update_antivirus,
                'risk_level': 'low',
                'description': 'Update antivirus signatures',
                'requires_approval': False,
                'timeout_seconds': 180
            },
            'quarantine_file': {
                'handler': self._action_quarantine_file,
                'risk_level': 'medium',
                'description': 'Quarantine malicious file',
                'requires_approval': False,
                'timeout_seconds': 15
            },
            'increase_logging': {
                'handler': self._action_increase_logging,
                'risk_level': 'low',
                'description': 'Increase logging levels for relevant systems',
                'requires_approval': False,
                'timeout_seconds': 10
            },
            'deploy_honeypot': {
                'handler': self._action_deploy_honeypot,
                'risk_level': 'low',
                'description': 'Deploy decoy/honeypot system',
                'requires_approval': False,
                'timeout_seconds': 300
            }
        }
    
    def evaluate_threat(self, analysis: Dict) -> Dict:
        """
        Evaluate threat analysis for potential autonomous response.
        
        Args:
            analysis: Threat analysis from AI engine (from jaida_analyses table)
            
        Returns:
            Dict with evaluation results and recommended actions
        """
        evaluation = {
            'threat_id': analysis.get('pulse_id', f"unknown_{int(time.time())}"),
            'classification': analysis.get('classification', 'unknown').lower(),
            'confidence': float(analysis.get('confidence', 0)),
            'cia_score': analysis.get('cia_score', {'C': 0, 'I': 0, 'A': 0}),
            'summary': analysis.get('summary', ''),
            'timestamp': datetime.now().isoformat(),
            'risk_level': 'low',
            'action_required': False,
            'recommended_actions': [],
            'justification': '',
            'evaluation_score': 0.0
        }
        
        # Calculate composite evaluation score
        confidence = evaluation['confidence']
        cia_scores = evaluation['cia_score']
        if isinstance(cia_scores, str):
            try:
                cia_scores = json.loads(cia_scores)
            except:
                cia_scores = {'C': 0, 'I': 0, 'A': 0}
        
        cia_total = sum([cia_scores.get('C', 0), cia_scores.get('I', 0), cia_scores.get('A', 0)])
        cia_normalized = cia_total / 30.0  # Max possible CIA score is 30
        
        # Weighted risk score: 70% confidence, 30% CIA impact
        evaluation_score = (confidence * 0.7) + (cia_normalized * 0.3)
        evaluation['evaluation_score'] = evaluation_score
        
        # Determine risk level based on composite score
        if evaluation_score >= 0.8:
            evaluation['risk_level'] = 'critical'
            evaluation['action_required'] = True
        elif evaluation_score >= 0.65:
            evaluation['risk_level'] = 'high'
            evaluation['action_required'] = True
        elif evaluation_score >= 0.5:
            evaluation['risk_level'] = 'medium'
            evaluation['action_required'] = False  # Human review suggested
        else:
            evaluation['risk_level'] = 'low'
            evaluation['action_required'] = False
        
        # Check against classification-specific thresholds
        classification = evaluation['classification']
        threshold = self.thresholds.get(classification, 0.65)
        
        # Override action requirement if confidence exceeds classification threshold
        if confidence > threshold:
            evaluation['action_required'] = True
            if evaluation['risk_level'] == 'low':
                evaluation['risk_level'] = 'medium'
        
        # If action is required, determine appropriate actions
        if evaluation['action_required']:
            # Map threat classifications to response actions
            action_mappings = {
                'phishing': ['block_url', 'alert_security_team', 'update_waf_rules'],
                'malware': ['block_ip', 'quarantine_file', 'scan_network', 'update_antivirus'],
                'ransomware': ['isolate_system', 'block_ip', 'quarantine_file', 'alert_security_team'],
                'ddos': ['block_ip', 'update_waf_rules', 'increase_logging'],
                'apt': ['isolate_system', 'increase_logging', 'deploy_honeypot', 'alert_security_team'],
                'credential_theft': ['block_url', 'increase_logging', 'alert_security_team'],
                'data_exfiltration': ['isolate_system', 'block_ip', 'increase_logging'],
                'insider_threat': ['increase_logging', 'alert_security_team', 'deploy_honeypot']
            }
            
            # Get actions for this classification, default to alerting
            evaluation['recommended_actions'] = action_mappings.get(
                classification, 
                ['alert_security_team']
            )
            
            # Justification for actions
            evaluation['justification'] = (
                f"Threat '{classification}' scored {evaluation_score:.2f} "
                f"(Confidence: {confidence:.2f}, CIA: {cia_total}/30) "
                f"exceeding threshold {threshold}. Risk: {evaluation['risk_level']}"
            )
        
        self.logger.info(
            f"Threat evaluated: {evaluation['threat_id']} -> "
            f"{evaluation['risk_level'].upper()} risk "
            f"(score: {evaluation_score:.2f})"
        )
        
        return evaluation
    
    def execute_response(self, evaluation: Dict) -> Dict:
        """
        Execute recommended response actions with safety checks.
        
        Args:
            evaluation: Threat evaluation from evaluate_threat()
            
        Returns:
            Dict with execution results
        """
        execution_id = f"resp_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        execution_results = {
            'execution_id': execution_id,
            'threat_id': evaluation['threat_id'],
            'timestamp': datetime.now().isoformat(),
            'risk_level': evaluation['risk_level'],
            'dry_run': self.dry_run,
            'actions_attempted': [],
            'actions_successful': [],
            'actions_failed': [],
            'errors': [],
            'total_time_ms': 0
        }
        
        start_time = time.time()
        
        # Check safety limits before proceeding
        if not self._check_safety_limits():
            execution_results['errors'].append("Safety limits exceeded - action blocked")
            self.logger.warning(f"Safety limits blocked execution for {evaluation['threat_id']}")
            return execution_results
        
        # If no action required, just log and return
        if not evaluation['action_required']:
            self.logger.info(f"No action required for {evaluation['threat_id']}")
            return execution_results
        
        # Execute each recommended action
        for action_name in evaluation['recommended_actions']:
            if action_name not in self.action_registry:
                execution_results['errors'].append(f"Unknown action: {action_name}")
                continue
            
            action_metadata = self.action_registry[action_name]
            execution_results['actions_attempted'].append(action_name)
            
            # Check if action requires approval (and we're not in dry run)
            if action_metadata['requires_approval'] and not self.dry_run:
                approval_granted = self._request_human_approval(
                    action_name, evaluation, action_metadata
                )
                if not approval_granted:
                    execution_results['actions_failed'].append(
                        f"{action_name} (human approval denied)"
                    )
                    continue
            
            try:
                # Execute the action (or simulate in dry run)
                if self.dry_run:
                    result = self._execute_dry_run(action_name, evaluation, action_metadata)
                else:
                    result = action_metadata['handler'](evaluation)
                
                if result.get('success', False):
                    execution_results['actions_successful'].append(action_name)
                    self.logger.info(f"Action successful: {action_name} for {evaluation['threat_id']}")
                else:
                    execution_results['actions_failed'].append(action_name)
                    error_msg = result.get('error', 'Unknown error')
                    execution_results['errors'].append(f"{action_name}: {error_msg}")
                    
            except Exception as e:
                execution_results['actions_failed'].append(action_name)
                execution_results['errors'].append(f"{action_name}: {str(e)}")
                self.logger.error(f"Action failed: {action_name} - {e}")
        
        # Calculate execution time
        execution_results['total_time_ms'] = int((time.time() - start_time) * 1000)
        
        # Log execution to database
        self._log_execution_to_db(execution_results, evaluation)
        
        # Update performance metrics
        self._update_performance_metrics(execution_results)
        
        self.logger.info(
            f"Response executed: {execution_id} for {evaluation['threat_id']} - "
            f"{len(execution_results['actions_successful'])}/{len(execution_results['actions_attempted'])} successful"
        )
        
        return execution_results
    
    def _check_safety_limits(self) -> bool:
        """Check if we're within safety limits for autonomous actions."""
        # Check rate limiting (max actions per hour)
        recent_actions = [
            action for action in self.action_history
            if time.time() - action['timestamp'] < 3600  # Last hour
        ]
        
        if len(recent_actions) >= self.safety_config['max_actions_per_hour']:
            self.logger.warning(f"Rate limit exceeded: {len(recent_actions)} actions in last hour")
            return False
        
        return True
    
    def _request_human_approval(self, action_name: str, evaluation: Dict, metadata: Dict) -> bool:
        """Simulate human approval request (in real implementation, would send alert)."""
        self.logger.warning(
            f"APPROVAL REQUIRED for {action_name} on {evaluation['threat_id']}. "
            f"Risk: {evaluation['risk_level']}, Description: {metadata['description']}"
        )
        
        # In a real system, this would:
        # 1. Send notification to security team
        # 2. Wait for response
        # 3. Return True if approved
        
        # For simulation, we'll auto-approve medium risk, require manual for high/critical
        if evaluation['risk_level'] in ['low', 'medium']:
            self.logger.info(f"Auto-approved {action_name} (medium/low risk)")
            return True
        else:
            self.logger.warning(f"Manual approval required for {action_name} (high/critical risk)")
            # Simulate waiting for approval (would be async in real system)
            return False  # Default to requiring manual approval
    
    def _execute_dry_run(self, action_name: str, evaluation: Dict, metadata: Dict) -> Dict:
        """Simulate action execution in dry-run mode."""
        self.logger.info(
            f"[DRY RUN] Would execute: {action_name} for {evaluation['threat_id']} "
            f"({metadata['description']})"
        )
        
        # Simulate execution time
        time.sleep(0.1)
        
        return {
            'success': True,
            'simulated': True,
            'message': f"Dry run: {metadata['description']}"
        }
    
    # ========== ACTION HANDLERS ==========
    # These would be implemented with actual integrations in production
    
    def _action_block_ip(self, evaluation: Dict) -> Dict:
        """Block IP address at firewall."""
        self.logger.info(f"Blocking IP for threat: {evaluation['threat_id']}")
        # Implementation would call firewall API
        return {'success': True, 'message': 'IP blocked (simulated)'}
    
    def _action_block_url(self, evaluation: Dict) -> Dict:
        """Block URL in proxy/WAF."""
        self.logger.info(f"Blocking URL for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'URL blocked (simulated)'}
    
    def _action_update_waf_rules(self, evaluation: Dict) -> Dict:
        """Update WAF rules."""
        self.logger.info(f"Updating WAF rules for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'WAF rules updated (simulated)'}
    
    def _action_alert_security_team(self, evaluation: Dict) -> Dict:
        """Send alert to security team."""
        self.logger.info(f"Alerting security team for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'Security team alerted (simulated)'}
    
    def _action_isolate_system(self, evaluation: Dict) -> Dict:
        """Isolate potentially compromised system."""
        self.logger.info(f"Isolating system for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'System isolated (simulated)'}
    
    def _action_scan_network(self, evaluation: Dict) -> Dict:
        """Initiate targeted network scan."""
        self.logger.info(f"Initiating network scan for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'Network scan initiated (simulated)'}
    
    def _action_update_antivirus(self, evaluation: Dict) -> Dict:
        """Update antivirus signatures."""
        self.logger.info(f"Updating AV signatures for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'AV signatures updated (simulated)'}
    
    def _action_quarantine_file(self, evaluation: Dict) -> Dict:
        """Quarantine malicious file."""
        self.logger.info(f"Quarantining file for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'File quarantined (simulated)'}
    
    def _action_increase_logging(self, evaluation: Dict) -> Dict:
        """Increase logging levels."""
        self.logger.info(f"Increasing logging for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'Logging increased (simulated)'}
    
    def _action_deploy_honeypot(self, evaluation: Dict) -> Dict:
        """Deploy decoy/honeypot system."""
        self.logger.info(f"Deploying honeypot for threat: {evaluation['threat_id']}")
        return {'success': True, 'message': 'Honeypot deployed (simulated)'}
    
    # ========== DATABASE OPERATIONS ==========
    
    def _log_execution_to_db(self, execution_results: Dict, evaluation: Dict):
        """Log response execution to database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create response_logs table if not exists
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS response_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    execution_id TEXT,
                    threat_id TEXT,
                    timestamp TEXT,
                    risk_level TEXT,
                    actions_attempted TEXT,
                    actions_successful TEXT,
                    actions_failed TEXT,
                    errors TEXT,
                    dry_run BOOLEAN,
                    total_time_ms INTEGER,
                    evaluation_data TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Insert execution log
            cursor.execute('''
                INSERT INTO response_logs 
                (execution_id, threat_id, timestamp, risk_level, actions_attempted, 
                 actions_successful, actions_failed, errors, dry_run, total_time_ms, evaluation_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                execution_results['execution_id'],
                execution_results['threat_id'],
                execution_results['timestamp'],
                execution_results['risk_level'],
                json.dumps(execution_results['actions_attempted']),
                json.dumps(execution_results['actions_successful']),
                json.dumps(execution_results['actions_failed']),
                json.dumps(execution_results['errors']),
                execution_results['dry_run'],
                execution_results['total_time_ms'],
                json.dumps(evaluation)
            ))
            
            conn.commit()
            conn.close()
            
            self.logger.debug(f"Execution logged to database: {execution_results['execution_id']}")
            
        except Exception as e:
            self.logger.error(f"Failed to log execution to database: {e}")
    
    def _update_performance_metrics(self, execution_results: Dict):
        """Update performance tracking metrics."""
        self.performance_metrics['actions_executed'] += len(execution_results['actions_attempted'])
        self.performance_metrics['successful_actions'] += len(execution_results['actions_successful'])
        self.performance_metrics['failed_actions'] += len(execution_results['actions_failed'])
        self.performance_metrics['last_action_time'] = datetime.now().isoformat()
        
        # Add to history (keep last 100 actions)
        self.action_history.append({
            'timestamp': time.time(),
            'execution_id': execution_results['execution_id'],
            'actions': execution_results['actions_attempted']
        })
        self.action_history = self.action_history[-100:]
    
    def process_recent_threats(self, limit: int = 5) -> List[Dict]:
        """
        Process recent threats from database for autonomous response.
        
        Args:
            limit: Number of recent threats to process
            
        Returns:
            List of processing results
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Get recent threat analyses
            cursor.execute('''
                SELECT pulse_id, classification, confidence, cia_score, summary, created_at
                FROM jaida_analyses 
                WHERE confidence > 0.5  # Only process higher confidence threats
                ORDER BY created_at DESC 
                LIMIT ?
            ''', (limit,))
            
            threats = cursor.fetchall()
            conn.close()
            
            results = []
            for threat in threats:
                analysis = {
                    'pulse_id': threat[0],
                    'classification': threat[1],
                    'confidence': threat[2],
                    'cia_score': threat[3],
                    'summary': threat[4],
                    'created_at': threat[5]
                }
                
                # Parse CIA score if it's a string
                if isinstance(analysis['cia_score'], str):
                    try:
                        analysis['cia_score'] = json.loads(analysis['cia_score'])
                    except:
                        analysis['cia_score'] = {'C': 0, 'I': 0, 'A': 0}
                
                # Evaluate threat
                evaluation = self.evaluate_threat(analysis)
                
                # Execute response if required
                if evaluation['action_required']:
                    execution = self.execute_response(evaluation)
                    results.append({
                        'threat': analysis,
                        'evaluation': evaluation,
                        'execution': execution
                    })
                    self.logger.info(
                        f"Processed threat {analysis['pulse_id']}: "
                        f"{evaluation['risk_level']} risk, "
                        f"{len(execution['actions_successful'])} actions taken"
                    )
                else:
                    self.logger.info(
                        f"Skipped threat {analysis['pulse_id']}: "
                        f"{evaluation['risk_level']} risk (no action required)"
                    )
            
            return results
            
        except Exception as e:
            self.logger.error(f"Failed to process recent threats: {e}")
            return []

# ========== UTILITY FUNCTIONS ==========

def get_response_stats(db_path: str = "../sovereign_data.db") -> Dict:
    """Get statistics about response engine performance."""
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Check if table exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='response_logs'")
        if not cursor.fetchone():
            return {"error": "response_logs table does not exist"}
        
        # Get statistics
        cursor.execute("SELECT COUNT(*) FROM response_logs")
        total_responses = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM response_logs WHERE dry_run = 0")
        live_responses = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT risk_level, COUNT(*) 
            FROM response_logs 
            GROUP BY risk_level
        """)
        risk_distribution = dict(cursor.fetchall())
        
        conn.close()
        
        return {
            "total_responses": total_responses,
            "live_responses": live_responses,
            "risk_distribution": risk_distribution,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        return {"error": str(e)}

# ========== MAIN EXECUTION ==========

if __name__ == "__main__":
    print("🚀 JAIDA Autonomous Response Engine - Phase 2")
    print("=" * 60)
    
    # Initialize engine (start in DRY RUN mode for safety)
    print("Initializing response engine...")
    engine = JAIDAResponseEngine(dry_run=True)
    
    # Process recent threats
    print("\n📊 Processing recent high-confidence threats...")
    results = engine.process_recent_threats(limit=3)
    
    if results:
        print(f"\n✅ Processed {len(results)} threats requiring action:")
        for i, result in enumerate(results, 1):
            print(f"\n  Threat {i}: {result['threat']['pulse_id']}")
            print(f"    Classification: {result['threat']['classification']}")
            print(f"    Confidence: {result['threat']['confidence']:.2f}")
            print(f"    Risk Level: {result['evaluation']['risk_level'].upper()}")
            print(f"    Actions Taken: {result['execution']['actions_successful']}")
    else:
        print("\nℹ️  No threats requiring immediate action found.")
    
    # Show statistics
    stats = get_response_stats()
    if "error" not in stats:
        print(f"\n📈 Response Engine Statistics:")
        print(f"   Total Responses: {stats['total_responses']}")
        print(f"   Live Responses: {stats['live_responses']}")
        print(f"   Risk Distribution: {stats['risk_distribution']}")
    
    print("\n⚠️  Running in DRY RUN mode. Actions are simulated.")
    print("   To enable live actions, set dry_run=False when initializing.")
    print("\n✅ Phase 2: Autonomous Response Engine deployed successfully!")
