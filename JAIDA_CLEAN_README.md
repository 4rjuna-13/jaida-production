# 🏛️ JAIDA v3.0 - Clean Production Release

## 🎯 What This Is
This is a clean, production-ready version of the JAIDA platform containing only essential files.

## 📁 Included Directories

### 🧠 Core Intelligence Engine (`intelligence_engine/`)
The 6-file architecture:
1. `otx_llm_pipeline_fixed.py` - Main pipeline
2. `optimized_analyst.py` - AI analyst with 60s timeout
3. `llm_analyst.py` - LLM interface
4. `jaida_db.py` - Database wrapper (SQLite CLI fix)
5. `cleanup_helpers.py` - Refactoring utilities
6. `pipeline_helpers.py` - Pipeline utilities
7. `start_jaida.sh` - One-command startup
8. `final_verification.sh` - Health check

### 🔗 Extended Modules
- `api_integrations/external_feeds.py` - External threat intel
- `crawlers/` - 5 intelligence crawlers
- `reporting/intelligence_reporter.py` - Enhanced reporting
- `system_integrator.py` - System integration core

## 🚀 Quick Start
```bash
./intelligence_engine/start_jaida.sh
./intelligence_engine/final_verification.sh
