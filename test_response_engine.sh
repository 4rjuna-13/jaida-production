#!/bin/bash
echo "🧪 Testing JAIDA Autonomous Response Engine - Phase 2"
echo "=================================================="

cd ~/omega-platform/omega-platform-clean

echo "1. Testing core response engine..."
python3 intelligence_engine/autonomous_response.py

echo ""
echo "2. Testing integration module..."
python3 intelligence_engine/integrate_response.py --mode=integrate

echo ""
echo "3. Patching existing pipeline..."
python3 intelligence_engine/patch_pipeline.py

echo ""
echo "✅ Phase 2 testing complete!"
echo ""
echo "🚀 Next steps:"
echo "   - Review response_engine.log for action logs"
echo "   - Check database for response_logs table"
echo "   - Run your OTX pipeline to see autonomous response in action"
echo "   - When ready, set dry_run=False for live actions (CAUTION)"
