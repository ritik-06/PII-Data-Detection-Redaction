from typing import List, Dict, Tuple
from enum import Enum
import hashlib

class RedactionMode(Enum):
    MASK = "mask"              # "John" -> "████"
    PARTIAL = "partial"        # "John" -> "J██n" 
    PLACEHOLDER = "placeholder" # "John" -> "[NAME]"
    HASH = "hash"              # "John" -> "PERSON_A1B2"

class TextRedactor:
    def __init__(self):
        """Initialize text redaction engine"""
        self.replacement_map = {
            'PERSON': '[NAME]',
            'LOCATION': '[LOCATION]',
            'EMAIL': '[EMAIL]',
            'PHONE': '[PHONE]',
            'SSN': '[SSN]',
            'CREDIT_CARD': '[CREDIT_CARD]',
            'ADDRESS': '[ADDRESS]',
            'ORG': '[ORGANIZATION]'
        }
    
    def redact_text(self, text: str, entities: List[Dict], 
                   mode: RedactionMode = RedactionMode.MASK) -> Tuple[str, List[Dict]]:
        """Redact PII from text using specified mode"""
        
        # Sort entities by start position (reverse order for replacement)
        entities_sorted = sorted(entities, key=lambda x: x['start'], reverse=True)
        
        redacted_text = text
        redaction_log = []
        
        for entity in entities_sorted:
            original = entity['text']
            start, end = entity['start'], entity['end']
            
            # Generate replacement based on mode
            if mode == RedactionMode.MASK:
                replacement = '█' * len(original)
            
            elif mode == RedactionMode.PARTIAL:
                if len(original) <= 2:
                    replacement = '█' * len(original)
                elif len(original) == 3:
                    replacement = original[0] + '█' + original[-1]
                else:
                    replacement = original[0] + '█' * (len(original) - 2) + original[-1]
            
            elif mode == RedactionMode.PLACEHOLDER:
                replacement = self.replacement_map.get(entity['label'], f"[{entity['label']}]")
            
            elif mode == RedactionMode.HASH:
                hash_obj = hashlib.md5(original.encode())
                hash_short = hash_obj.hexdigest()[:4].upper()
                replacement = f"{entity['label']}_{hash_short}"
            
            # Apply replacement
            redacted_text = redacted_text[:start] + replacement + redacted_text[end:]
            
            # Log the redaction
            redaction_log.append({
                'original': original,
                'replacement': replacement,
                'label': entity['label'],
                'start': start,
                'end': end,
                'confidence': entity['confidence']
            })
        
        return redacted_text, redaction_log
    
    def get_statistics(self, entities: List[Dict]) -> Dict:
        """Generate statistics about detected PII"""
        if not entities:
            return {
                'total_entities': 0,
                'by_type': {},
                'by_method': {},
                'avg_confidence': 0.0
            }
        
        # Count by type
        by_type = {}
        by_method = {}
        total_confidence = 0
        
        for entity in entities:
            # By type
            pii_type = entity['label']
            by_type[pii_type] = by_type.get(pii_type, 0) + 1
            
            # By method
            method = entity['method']
            by_method[method] = by_method.get(method, 0) + 1
            
            # Confidence
            total_confidence += entity['confidence']
        
        return {
            'total_entities': len(entities),
            'by_type': by_type,
            'by_method': by_method,
            'avg_confidence': round(total_confidence / len(entities), 2)
        }