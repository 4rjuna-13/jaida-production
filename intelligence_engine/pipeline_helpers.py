"""
Helper functions for the OTX-LLM pipeline.
Extracts logic from long functions for better readability.
"""

def validate_pulse_data(pulse):
    """Validate pulse data before processing."""
    required_fields = ['id', 'name', 'description', 'TLP']
    for field in required_fields:
        if field not in pulse:
            return False
    return True

def format_for_analysis(pulse):
    """Format pulse data for LLM analysis."""
    return {
        'id': pulse.get('id', ''),
        'name': pulse.get('name', '')[:100],
        'description': pulse.get('description', '')[:500],
        'tlp': pulse.get('TLP', 'white')
    }

def create_analysis_batch(pulses, batch_size=5):
    """Create batches for analysis."""
    for i in range(0, len(pulses), batch_size):
        yield pulses[i:i + batch_size]
