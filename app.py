import streamlit as st
import requests
import pandas as pd
import json
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="PII Detection & Redaction",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Constants
API_URL = "http://localhost:8000"

def main():
    """Main Streamlit application"""
    
    # Header
    st.title("🔒 PII Detection & Redaction System")
    st.markdown("**Automatically detect and redact sensitive personal information**")
    st.markdown("---")
    
    # Sidebar settings
    with st.sidebar:
        st.header("⚙️ Settings")
        
        redaction_mode = st.selectbox(
            "Redaction Mode:",
            ["mask", "partial", "placeholder", "hash"],
            help="Choose how to redact detected PII"
        )
        
        confidence_threshold = st.slider(
            "Confidence Threshold:",
            0.0, 1.0, 0.5, 0.1,
            help="Minimum confidence for PII detection"
        )
        
        st.markdown("---")
        st.markdown("### 📋 Redaction Modes")
        st.markdown("• **Mask**: Replace with ████")
        st.markdown("• **Partial**: Show first/last chars")
        st.markdown("• **Placeholder**: Use [NAME], [EMAIL]")
        st.markdown("• **Hash**: Use PERSON_A1B2")
    
    # Main interface
    col1, col2 = st.columns([2, 1])
    
    with col1:
        # Sample text for demo
        sample_text = """Hi, I'm John Smith from New York. You can reach me at john.smith@email.com or call me at (555) 123-4567. 

My address is 123 Main Street, New York, NY 10001. For verification, my SSN is 123-45-6789.

Please contact Sarah Johnson at sarah.j@company.com if you need more information."""
        
        # Text input
        st.subheader("📝 Enter Text to Analyze")
        input_text = st.text_area(
            "",
            value=sample_text,
            height=200,
            placeholder="Paste your text here..."
        )
        
        # Process button
        if st.button("🔍 Analyze & Redact Text", type="primary", use_container_width=True):
            if input_text.strip():
                process_text(input_text, redaction_mode, confidence_threshold)
            else:
                st.error("⚠️ Please enter some text to analyze!")
    
    with col2:
        st.subheader("ℹ️ About This System")
        st.info("""
        This system uses advanced NLP to detect:
        
        • **Names** (People, Organizations)
        • **Contact Info** (Emails, Phones)  
        • **Locations** (Addresses, Cities)
        • **Sensitive IDs** (SSN, Credit Cards)
        
        **Technology Stack:**
        - SpaCy for Named Entity Recognition
        - Hugging Face Transformers
        - Regex patterns for structured data
        - FastAPI backend
        - Streamlit frontend
        """)

def process_text(text, mode, confidence):
    """Send text to API for processing"""
    
    with st.spinner("🤖 Detecting PII entities..."):
        try:
            # Check if API is running
            health_response = requests.get(f"{API_URL}/health", timeout=5)
            
            if health_response.status_code != 200:
                st.error("❌ API is not responding. Make sure to run `python api.py` first!")
                return
            
            # Send text for processing
            response = requests.post(
                f"{API_URL}/detect-pii",
                json={
                    "text": text,
                    "redaction_mode": mode,
                    "min_confidence": confidence
                },
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                display_results(result)
            else:
                st.error(f"❌ API Error: {response.status_code}")
                st.error(response.text)
        
        except requests.exceptions.ConnectionError:
            st.error("❌ **Cannot connect to API!**")
            st.error("Please make sure to run `python api.py` in another terminal first.")
        except requests.exceptions.Timeout:
            st.error("❌ Request timed out. The text might be too long.")
        except Exception as e:
            st.error(f"❌ Unexpected error: {str(e)}")

def display_results(result):
    """Display the analysis results"""
    
    if not result['success']:
        st.error(f"❌ Processing failed: {result['message']}")
        return
    
    # Success message
    st.success(f"✅ {result['message']}")
    
    # Statistics overview
    st.subheader("📊 Detection Summary")
    stats = result['statistics']
    
    if stats['total_entities'] > 0:
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.metric("🎯 PII Found", stats['total_entities'])
        with col2:
            st.metric("🎲 Avg Confidence", f"{stats['avg_confidence']:.1%}")
        with col3:
            st.metric("🏷️ Entity Types", len(stats['by_type']))
        with col4:
            st.metric("🔧 Detection Methods", len(stats['by_method']))
        
        # Entity breakdown chart
        if stats['by_type']:
            st.subheader("📈 PII Types Detected")
            
            # Create DataFrame for chart
            chart_data = pd.DataFrame(
                list(stats['by_type'].items()),
                columns=['PII Type', 'Count']
            )
            
            # Display as bar chart
            st.bar_chart(chart_data.set_index('PII Type'))
    
    else:
        st.info("ℹ️ No PII entities detected in the text.")
    
    # Text comparison
    st.subheader("📄 Original vs Redacted Text")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("**🔓 Original Text:**")
        st.text_area("", result['original_text'], height=250, disabled=True, key="original")
    
    with col2:
        st.markdown("**🔒 Redacted Text:**")
        st.text_area("", result['redacted_text'], height=250, disabled=True, key="redacted")
    
    # Detailed entities table
    if result['entities_found']:
        st.subheader("🔍 Detected PII Entities")
        
        # Prepare data for table
        entities_data = []
        for entity in result['entities_found']:
            entities_data.append({
                'Text': entity['text'],
                'Type': entity['label'],
                'Confidence': f"{entity['confidence']:.1%}",
                'Method': entity['method'],
                'Position': f"{entity['start']}-{entity['end']}"
            })
        
        df = pd.DataFrame(entities_data)
        st.dataframe(df, use_container_width=True)
    
    # Download section
    st.subheader("💾 Download Results")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.download_button(
            "📄 Download Redacted Text",
            result['redacted_text'],
            file_name=f"redacted_text_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            mime="text/plain"
        )
    
    with col2:
        report = json.dumps(result, indent=2)
        st.download_button(
            "📊 Download Full Report",
            report,
            file_name=f"pii_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            mime="application/json"
        )
    
    with col3:
        if result['entities_found']:
            csv_data = pd.DataFrame(result['entities_found']).to_csv(index=False)
            st.download_button(
                "📈 Download Entities CSV",
                csv_data,
                file_name=f"pii_entities_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv"
            )

# Footer
def show_footer():
    st.markdown("---")
    st.markdown("""
    <div style='text-align: center'>
        <p>Built with ❤️ using Streamlit, FastAPI, SpaCy & Hugging Face Transformers</p>
    </div>
    """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()
    show_footer()