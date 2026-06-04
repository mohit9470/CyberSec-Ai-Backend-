import hashlib
import random
import os
from typing import List
import httpx

def get_fallback_embedding(text: str) -> List[float]:
    """
    Generates a deterministic 1536-dimensional unit vector from a text string.
    Uses the Hashing Trick (Feature Hashing) with word tokens and bigrams
    to ensure that texts sharing common words/phrases have higher cosine similarity.
    """
    import re
    vector = [0.0] * 1536
    if not text:
        vector[0] = 1.0
        return vector
        
    # Clean text and extract lowercase alphanumeric word tokens
    tokens = re.findall(r'[a-zA-Z0-9]+', text.lower())
    
    # Generate bigrams to capture local phrase ordering
    bigrams = [f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens) - 1)]
    
    # Combine tokens and bigrams as features
    features = tokens + bigrams
    
    if not features:
        vector[0] = 1.0
        return vector
        
    for feature in features:
        # Generate a deterministic hash for the feature
        hasher = hashlib.sha256(feature.encode('utf-8'))
        digest = hasher.digest()
        
        # Map first 4 bytes to index 0-1535
        idx_val = int.from_bytes(digest[:4], byteorder='big')
        index = idx_val % 1536
        
        # Use 5th byte to determine sign (+1 or -1) to reduce collision bias
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        
        vector[index] += sign
        
    # Normalize to unit length (L2 norm = 1.0)
    norm = sum(x * x for x in vector) ** 0.5
    if norm > 0:
        vector = [x / norm for x in vector]
    else:
        vector = [0.0] * 1536
        vector[0] = 1.0
        
    return vector

def get_embedding(text: str) -> List[float]:
    """
    Retrieves vector embedding for given text.
    Uses OpenAI's text-embedding-3-small if OPENAI_API_KEY is available.
    Otherwise, falls back to deterministic random vector generator.
    """
    openai_api_key = os.environ.get("OPENAI_API_KEY")
    if not openai_api_key:
        return get_fallback_embedding(text)
        
    try:
        response = httpx.post(
            "https://api.openai.com/v1/embeddings",
            headers={
                "Authorization": f"Bearer {openai_api_key}",
                "Content-Type": "application/json"
            },
            json={
                "input": text,
                "model": "text-embedding-3-small"
            },
            timeout=10.0
        )
        if response.status_code == 200:
            return response.json()["data"][0]["embedding"]
        else:
            return get_fallback_embedding(text)
    except Exception:
        return get_fallback_embedding(text)
