import spacy
import re
from transformers import pipeline
from typing import List, Dict
import logging

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class PIIDetector:
    def __init__(self):
        """Initialize PII detection models"""
        try:
            # Load SpaCy model for names and locations
            self.nlp = spacy.load("en_core_web_sm")
            logger.info("SpaCy model loaded successfully")
            
            # Load Hugging Face model for advanced NER
            self.ner_pipeline = pipeline(
                "ner", 
                model="dslim/bert-base-NER",
                aggregation_strategy="simple"
            )
            logger.info("Hugging Face model loaded successfully")
            
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            raise
        
        # Regex patterns for specific PII types
        self.patterns = {
            'EMAIL': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PHONE': r'(\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})',
            'SSN': r'\b\d{3}-?\d{2}-?\d{4}\b',
            'CREDIT_CARD': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
            'ADDRESS': r'\b\d+\s+[A-Za-z0-9\s,]+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b'
        }
    
    def detect_pii_entities(self, text: str) -> List[Dict]:
        """Main method to detect all PII in text"""
        entities = []
        
        # Method 1: SpaCy NER for names and locations
        entities.extend(self._detect_with_spacy(text))
        
        # Method 2: Hugging Face NER for additional coverage
        entities.extend(self._detect_with_transformers(text))
        
        # Method 3: Regex patterns for structured data
        entities.extend(self._detect_with_regex(text))
        
        # Remove duplicates and overlaps
        return self._clean_entities(entities)
    
    def _detect_with_spacy(self, text: str) -> List[Dict]:
        """Use SpaCy to detect names and locations"""
        entities = []
        doc = self.nlp(text)
        
        for ent in doc.ents:
            if ent.label_ in ['PERSON', 'GPE', 'LOC', 'ORG']:
                entities.append({
                    'text': ent.text,
                    'label': 'PERSON' if ent.label_ == 'PERSON' else 'LOCATION',
                    'start': ent.start_char,
                    'end': ent.end_char,
                    'confidence': 0.9,
                    'method': 'SpaCy'
                })
        return entities
    
    def _detect_with_transformers(self, text: str) -> List[Dict]:
        """Use Hugging Face transformers for NER"""
        entities = []
        try:
            results = self.ner_pipeline(text)
            for result in results:
                # Clean up the text (remove ## tokens)
                clean_text = result['word'].replace('##', '')
                entities.append({
                    'text': clean_text,
                    'label': result['entity_group'].upper(),
                    'start': result['start'],
                    'end': result['end'],
                    'confidence': result['score'],
                    'method': 'HuggingFace'
                })
        except Exception as e:
            logger.warning(f"Transformers detection failed: {e}")
        
        return entities
    
    def _detect_with_regex(self, text: str) -> List[Dict]:
        """Use regex patterns to detect structured PII"""
        entities = []
        
        for pii_type, pattern in self.patterns.items():
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                entities.append({
                    'text': match.group(),
                    'label': pii_type,
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 1.0,
                    'method': 'Regex'
                })
        
        return entities
    
    def _clean_entities(self, entities: List[Dict]) -> List[Dict]:
        """Remove overlapping entities, keeping highest confidence"""
        if not entities:
            return []
        
        # Sort by start position
        entities.sort(key=lambda x: x['start'])
        cleaned = []
        
        for entity in entities:
            # Check if it overlaps with any existing entity
            overlap = False
            for existing in cleaned:
                if (entity['start'] < existing['end'] and 
                    entity['end'] > existing['start']):
                    # There's an overlap
                    if entity['confidence'] > existing['confidence']:
                        # Replace with higher confidence entity
                        cleaned.remove(existing)
                        cleaned.append(entity)
                    overlap = True
                    break
            
            if not overlap:
                cleaned.append(entity)
        
        return sorted(cleaned, key=lambda x: x['start'])