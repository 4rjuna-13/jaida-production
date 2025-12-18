#!/usr/bin/env python3
"""
Integration script for JAIDA Response Engine.
Connects the autonomous response system to the existing OTX-LLM pipeline.
"""

import sys
import time
from datetime import datetime
from autonomous_response import JAIDAResponseEngine, get_response_stats

def integrate_with_pipeline():
    """
    Integrate response engine with existing OTX-LLM pipeline.
    This function would be called from otx_llm_pipeline_fixed.py
    """
    print("🔗 Integrating Autonomous Response Engine with OTX-LLM Pipeline")
    print("=" * 70)
    
    # Initialize response engine (start with dry_run=True for safety)
    response_engine = JAIDAResponseEngine(dry_run=True)
    
    print("✅ Response engine initialized and ready")
    print("   Mode: DRY RUN (simulation only)")
    print("   Actions will be logged but not executed")
    print()
    
    return response_engine

def process_new_analysis(analysis_result, response_engine):
    """
    Process a new AI analysis result through the response engine.
    
    Args:
        analysis_result: Analysis from LLM (dict format)
        response_engine: Initialized JAIDAResponseEngine instance
    
    Returns:
        Dict with response execution results
    """
    print(f"🔄 Processing new threat analysis: {analysis_result.get('pulse_id', 'unknown')}")
    
    # Evaluate threat for autonomous response
    evaluation = response_engine.evaluate_threat(analysis_result)
    
    # Execute response if required
    if evaluation['action_required']:
        print(f"   ⚠️  Action required: {evaluation['risk_level'].upper()} risk detected")
        print(f"   📋 Recommended actions: {evaluation['recommended_actions']}")
        
        execution = response_engine.execute_response(evaluation)
        
        print(f"   ✅ Response executed: {execution['execution_id']}")
        print(f"      Successful actions: {len(execution['actions_successful'])}")
        
        return {
            'analysis': analysis_result,
            'evaluation': evaluation,
            'execution': execution,
            'autonomous_response': True
        }
    else:
        print(f"   ℹ️  No action required: {evaluation['risk_level']} risk")
        return {
            'analysis': analysis_result,
            'evaluation': evaluation,
            'execution': None,
            'autonomous_response': False
        }

def monitor_and_respond(interval_minutes=5):
    """
    Continuous monitoring and response function.
    Runs as a background service to process new threats.
    
    Args:
        interval_minutes: How often to check for new threats
    """
    print("👁️  Starting autonomous threat monitoring service")
    print(f"   Check interval: {interval_minutes} minutes")
    print("   Press Ctrl+C to stop\n")
    
    response_engine = JAIDAResponseEngine(dry_run=True)
    
    try:
        check_count = 0
        while True:
            check_count += 1
            print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Check #{check_count}")
            print("-" * 40)
            
            # Process recent threats
            results = response_engine.process_recent_threats(limit=5)
            
            if results:
                print(f"   Processed {len(results)} threats requiring action")
            else:
                print("   No immediate threats requiring action")
            
            # Show stats every 5 checks
            if check_count % 5 == 0:
                stats = get_response_stats()
                if "error" not in stats:
                    print(f"\n📊 Response Engine Stats:")
                    print(f"   Total responses: {stats['total_responses']}")
                    print(f"   Live responses: {stats['live_responses']}")
            
            # Wait for next check
            print(f"\n⏳ Next check in {interval_minutes} minutes...")
            time.sleep(interval_minutes * 60)
            
    except KeyboardInterrupt:
        print("\n\n🛑 Monitoring service stopped by user")
        print("✅ Response engine shutdown complete")

def main():
    """Main function for standalone execution."""
    import argparse
    
    parser = argparse.ArgumentParser(description='JAIDA Autonomous Response Engine')
    parser.add_argument('--mode', choices=['integrate', 'monitor', 'stats'], 
                       default='integrate', help='Operation mode')
    parser.add_argument('--interval', type=int, default=5,
                       help='Monitoring interval in minutes (monitor mode only)')
    parser.add_argument('--live', action='store_true',
                       help='Enable live actions (CAUTION: will execute real actions)')
    
    args = parser.parse_args()
    
    print("🏛️  JAIDA Autonomous Response Engine - Integration Module")
    print("=" * 60)
    
    if args.mode == 'integrate':
        # Integration mode - returns engine for use in pipeline
        engine = integrate_with_pipeline()
        
        # Test with a sample analysis
        print("\n🧪 Test with sample analysis:")
        sample_analysis = {
            'pulse_id': 'test_123',
            'classification': 'phishing',
            'confidence': 0.82,
            'cia_score': {'C': 5, 'I': 7, 'A': 4},
            'summary': 'Test phishing campaign'
        }
        
        result = process_new_analysis(sample_analysis, engine)
        print(f"\n✅ Integration test complete: {'Action taken' if result['autonomous_response'] else 'No action'}")
        
    elif args.mode == 'monitor':
        # Continuous monitoring mode
        monitor_and_respond(interval_minutes=args.interval)
        
    elif args.mode == 'stats':
        # Statistics mode
        stats = get_response_stats()
        if "error" in stats:
            print(f"❌ Error: {stats['error']}")
        else:
            print("📈 Response Engine Statistics:")
            print(f"   Total responses: {stats['total_responses']}")
            print(f"   Live responses: {stats['live_responses']}")
            print(f"   Risk distribution: {stats['risk_distribution']}")
            print(f"   Last updated: {stats['timestamp']}")

if __name__ == "__main__":
    main()
