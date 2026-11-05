#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RAG "Experience Buffer" for jix Architecture - Mid-Term Memory (Phase 3)

This module implements a localized vector memory system using ChromaDB or FAISS
to prevent the model from solving the same reverse-engineering problems from scratch.

Features:
  - Storage Backend: Lightweight local vector database (ChromaDB/FAISS)
  - Vectorizing Successes: Extract User Intent + Final Correct Code from logs
  - Embedding Model Integration: Local embedding models for semantic search
  - Pre-Generation Context Retrieval: Top 2 semantic matches injected into context

Usage:
    from bridge.rag_experience_buffer import ExperienceBuffer
    
    buffer = ExperienceBuffer()
    
    # Add a successful session to the experience buffer
    await buffer.add_experience("Extract vtable from address 0x1234", 
                                "def extract_vtable(addr): ...")
    
    # Retrieve relevant experiences for a new query
    results = await buffer.retrieve("Extract vtable from address 0x5678")
"""

import asyncio
import json
import os
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, asdict


# Try to import ChromaDB first (preferred), fallback to FAISS
try:
    import chromadb
    from chromadb.config import Settings
    CHROMA_AVAILABLE = True
except ImportError:
    CHROMA_AVAILABLE = False
    
    try:
        import faiss
        import numpy as np
        FAISS_AVAILABLE = True
    except ImportError:
        FAISS_AVAILABLE = False


@dataclass
class VectorDocument:
    """Represents a vector document in the experience buffer."""
    id: str
    user_intent: str
    final_code: str
    similarity_score: float
    metadata: Dict[str, Any]
    
    def to_dict(self):
        return asdict(self)


class EmbeddingModelManager:
    """
    Manages local embedding models for semantic search.
    
    Supports:
      - Sentence-Transformers (CPU/GPU)
      - HuggingFace transformers
      - ONNX runtime for optimized inference
    
    Usage:
        from bridge.embedding_model_manager import EmbeddingModelManager
        
        manager = EmbeddingModelManager()
        embeddings = await manager.embed("Extract vtable from address 0x1234")
    """
    
    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2", 
                 device: str = "cpu"):
        self.model_name = model_name
        self.device = device
        
        # Try different embedding backends in order of preference
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(model_name, device=device)
            self._backend = "sentence-transformers"
        except ImportError:
            
            try:
                from transformers import AutoTokenizer, AutoModel
                self._tokenizer = AutoTokenizer.from_pretrained(model_name)
                self._model = AutoModel.from_pretrained(model_name)
                self._backend = "transformers"
            except ImportError:
                
                try:
                    import onnxruntime as ort
                    from sentence_transformers import SentenceTransformer
                    self._model = SentenceTransformer(model_name, device=device)
                    self._backend = "onnx"
                except ImportError:
                    # Fallback to simple TF-IDF embedding
                    self._backend = "tfidf"
    
    async def embed(self, text: str) -> List[float]:
        """Embed a single text string."""
        
        if self._backend == "sentence-transformers":
            return self._model.encode([text], convert_to_numpy=True)[0].tolist()
        
        elif self._backend == "transformers":
            inputs = self._tokenizer(text, return_tensors="pt", padding=True, truncation=True)
            with torch.no_grad():
                outputs = self._model(**inputs)
                embeddings = outputs.last_hidden_state.mean(dim=1).squeeze()
            return embeddings.tolist()
        
        elif self._backend == "onnx":
            return self._model.encode([text], convert_to_numpy=True)[0].tolist()
        
        else:  # TF-IDF fallback
            from sklearn.feature_extraction.text import TfidfVectorizer
            vectorizer = TfidfVectorizer(stop_words='english', max_features=100)
            tfidf_matrix = vectorizer.fit_transform([text])
            return tfidf_matrix.toarray().flatten().tolist()
    
    async def embed_batch(self, texts: List[str]) -> List[List[float]]:
        """Embed multiple text strings in batch."""
        
        if self._backend == "sentence-transformers":
            embeddings = self._model.encode(texts, convert_to_numpy=True)
            return [emb.tolist() for emb in embeddings]
        
        elif self._backend == "transformers":
            inputs = self._tokenizer(
                texts, 
                return_tensors="pt", 
                padding=True, 
                truncation=True,
                max_length=512
            )
            with torch.no_grad():
                outputs = self._model(**inputs)
                embeddings = outputs.last_hidden_state.mean(dim=1).squeeze()
            return [emb.tolist() for emb in embeddings]
        
        elif self._backend == "onnx":
            embeddings = self._model.encode(texts, convert_to_numpy=True)
            return [emb.tolist() for emb in embeddings]
        
        else:  # TF-IDF fallback
            from sklearn.feature_extraction.text import TfidfVectorizer
            vectorizer = TfidfVectorizer(stop_words='english', max_features=100)
            tfidf_matrix = vectorizer.fit_transform(texts)
            return [tfidf_matrix.toarray().flatten().tolist() for _ in texts]


class VectorDatabaseManager:
    """
    Manages the local vector database (ChromaDB or FAISS).
    
    Features:
      - ChromaDB for semantic search with built-in persistence
      - FAISS for high-performance approximate nearest neighbor search
      - Automatic fallback between backends
    
    Usage:
        from bridge.vector_database_manager import VectorDatabaseManager
        
        db = VectorDatabaseManager()
        
        # Add a document
        await db.add_document("user_intent", "final_code", metadata)
        
        # Retrieve similar documents
        results = await db.similarity_search("query_text", top_k=2, threshold=0.85)
    """
    
    def __init__(self, data_dir: str = "memory/vector_db"):
        self.data_dir = data_dir
        self.chroma_path = os.path.join(data_dir, "chroma")
        self.faiss_index_path = os.path.join(data_dir, "faiss.index")
        
        # Initialize embedding model manager
        self.embedding_model = EmbeddingModelManager()
        
        # ChromaDB client (if available)
        if CHROMA_AVAILABLE:
            try:
                self._chroma_client = chromadb.PersistentClient(path=self.chroma_path)
                self._collection = self._chroma_client.get_or_create_collection(
                    name="experience_buffer",
                    metadata={"hnsw:space": "cosine"}  # Cosine similarity for semantic search
                )
                self._backend = "chroma"
            except Exception as e:
                print(f"[RAG] ChromaDB initialization failed: {e}, falling back to FAISS")
                self._backend = None
        
        # FAISS index (if available)
        if FAISS_AVAILABLE and not CHROMA_AVAILABLE:
            try:
                dim = 384  # Default dimension for all-MiniLM-L6-v2
                self._faiss_index = faiss.IndexFlatIP(dim, faiss.METRIC_INNER_PRODUCT)
                self._embeddings = []
                self._texts = []
                self._metadata = {}
                self._backend = "faiss"
            except Exception as e:
                print(f"[RAG] FAISS initialization failed: {e}")
                self._backend = None
        
        # Fallback to TF-IDF (simplest)
        if not CHROMA_AVAILABLE and not FAISS_AVAILABLE:
            from sklearn.feature_extraction.text import TfidfVectorizer
            self._vectorizer = TfidfVectorizer(stop_words='english', max_features=100)
            self._tfidf_matrix = None
            self._texts = []
            self._metadata = {}
            self._backend = "tfidf"
    
    async def add_document(self, user_intent: str, final_code: str, 
                          metadata: Dict[str, Any] = None):
        """Add a new document to the experience buffer."""
        
        if self._backend == "chroma":
            await self._add_to_chroma(user_intent, final_code, metadata)
        
        elif self._backend == "faiss":
            await self._add_to_faiss(user_intent, final_code, metadata)
        
        else:  # TF-IDF fallback
            await self._add_to_tfidf(user_intent, final_code, metadata)
    
    async def _add_to_chroma(self, user_intent: str, final_code: str, 
                            metadata: Dict[str, Any]):
        """Add document to ChromaDB."""
        
        embedding = await self.embedding_model.embed(user_intent)
        
        # Create a unique ID for this document
        doc_id = f"{user_intent[:20]}_{len(self._chroma_client.get_collection('experience_buffer').get())}"
        
        collection = self._chroma_client.get_or_create_collection("experience_buffer")
        
        # Add the document to ChromaDB
        collection.add(
            documents=[final_code],  # Store the code as the payload
            ids=[doc_id],
            embeddings=[embedding],
            metadata={
                "user_intent": user_intent,
                **({} if not metadata else metadata)
            }
        )
    
    async def _add_to_faiss(self, user_intent: str, final_code: str, 
                           metadata: Dict[str, Any]):
        """Add document to FAISS."""
        
        dim = 384  # Default dimension for all-MiniLM-L6-v2
        
        embedding = await self.embedding_model.embed(user_intent)
        
        # Append to the index
        self._embeddings.append(embedding)
        self._texts.append(final_code)
        
        if metadata:
            self._metadata[doc_id] = metadata
    
    async def _add_to_tfidf(self, user_intent: str, final_code: str, 
                           metadata: Dict[str, Any]):
        """Add document to TF-IDF (fallback)."""
        
        doc_id = f"{user_intent[:20]}_{len(self._texts)}"
        
        self._texts.append(final_code)
        
        if metadata:
            self._metadata[doc_id] = metadata
    
    async def similarity_search(self, query_text: str, top_k: int = 2, 
                               threshold: float = 0.85) -> List[VectorDocument]:
        """Search for similar documents and return top matches."""
        
        if self._backend == "chroma":
            results = await self._search_chroma(query_text, top_k, threshold)
        
        elif self._backend == "faiss":
            results = await self._search_faiss(query_text, top_k, threshold)
        
        else:  # TF-IDF fallback
            results = await self._search_tfidf(query_text, top_k, threshold)
        
        return results
    
    async def _search_chroma(self, query_text: str, top_k: int, 
                            threshold: float) -> List[VectorDocument]:
        """Search ChromaDB for similar documents."""
        
        embedding = await self.embedding_model.embed(query_text)
        
        # Get the collection
        collection = self._chroma_client.get_collection("experience_buffer")
        
        # Query with similarity threshold
        results = collection.query(
            query_embeddings=[embedding],
            n_results=top_k,
            where={"$gte": [threshold]}  # Filter by similarity score
        )
        
        documents = []
        for i in range(len(results["ids"][0])):
            if len(results["metadatas"][0]) > i and results["metadatas"][0][i]:
                metadata = results["metadatas"][0][i]
                user_intent = metadata.get("user_intent", "")
                
                documents.append(VectorDocument(
                    id=results["ids"][0][i],
                    user_intent=user_intent,
                    final_code=results["documents"][0][i],
                    similarity_score=float(results["distances"][0][i]),
                    metadata=metadata
                ))
        
        return documents
    
    async def _search_faiss(self, query_text: str, top_k: int, 
                           threshold: float) -> List[VectorDocument]:
        """Search FAISS for similar documents."""
        
        dim = 384  # Default dimension for all-MiniLM-L6-v2
        
        embedding = await self.embedding_model.embed(query_text)
        embedding_np = np.array([embedding]).astype('float32')
        
        # Search the index
        distances, indices = self._faiss_index.search(embedding_np, top_k)
        
        documents = []
        for i in range(top_k):
            if len(self._texts) > indices[0][i]:
                text_idx = indices[0][i]
                
                # Get similarity score (convert from inner product to cosine)
                sim_score = distances[0][i]
                
                documents.append(VectorDocument(
                    id=f"faiss_{text_idx}",
                    user_intent=self._texts[text_idx][:100],  # Approximate intent
                    final_code=self._texts[text_idx],
                    similarity_score=float(sim_score),
                    metadata={}
                ))
        
        return documents
    
    async def _search_tfidf(self, query_text: str, top_k: int, 
                           threshold: float) -> List[VectorDocument]:
        """Search TF-IDF for similar documents (fallback)."""
        
        from sklearn.feature_extraction.text import TfidfVectorizer
        
        # Transform the query
        query_vector = self._vectorizer.transform([query_text])
        
        # Compute cosine similarity
        if self._tfidf_matrix is None:
            return []
        
        similarities = query_vector.dot(self._tfidf_matrix.toarray())
        
        # Get top-k indices
        top_indices = np.argsort(similarities)[::-1][:top_k]
        
        documents = []
        for idx in top_indices:
            if similarities[idx] >= threshold and len(self._texts) > idx:
                text_idx = int(idx)
                
                documents.append(VectorDocument(
                    id=f"tfidf_{text_idx}",
                    user_intent=self._texts[text_idx][:100],  # Approximate intent
                    final_code=self._texts[text_idx],
                    similarity_score=float(similarities[idx]),
                    metadata={}
                ))
        
        return documents


class ExperienceBuffer:
    """
    High-level API for the RAG experience buffer.
    
    Features:
      - Add successful sessions to the buffer
      - Retrieve relevant experiences for new queries
      - Pre-generation context injection into LLM prompts
    
    Usage:
        from bridge.experience_buffer import ExperienceBuffer
        
        buffer = ExperienceBuffer()
        
        # After a successful session, add it to the buffer
        await buffer.add_experience(
            user_intent="Extract vtable from address 0x1234",
            final_code="def extract_vtable(addr): ..."
        )
        
        # Before generating a response, retrieve relevant experiences
        context = await buffer.retrieve_context("Extract vtable from address 0x5678")
    """
    
    def __init__(self, data_dir: str = "memory/vector_db"):
        self.vector_db = VectorDatabaseManager(data_dir)
    
    async def add_experience(self, user_intent: str, final_code: str, 
                            metadata: Dict[str, Any] = None):
        """Add a successful session to the experience buffer."""
        
        await self.vector_db.add_document(user_intent, final_code, metadata)
    
    async def retrieve_context(self, query_text: str, top_k: int = 2, 
                              threshold: float = 0.85) -> Dict[str, Any]:
        """
        Retrieve relevant experiences for a new query and inject into context.
        
        Returns:
            Dict with "retrieved_experiences" (list of VectorDocuments) and
            "injection_string" (formatted string to inject into LLM prompt).
        """
        
        results = await self.vector_db.similarity_search(query_text, top_k, threshold)
        
        # Format the retrieved experiences for injection into the LLM context window
        if len(results) > 0:
            injection_parts = [
                "<past_successes>",
                "=== RETRIEVED EXPERIENCES ===",
                ""
            ]
            
            for i, doc in enumerate(results):
                injection_parts.append(f"--- Experience {i+1} (similarity: {doc.similarity_score:.2f}) ---")
                injection_parts.append(f"User Intent: {doc.user_intent}")
                injection_parts.append(f"Final Code:\n{doc.final_code}")
                injection_parts.append("")
            
            injection_parts.append("</past_successes>")
            
            injection_string = "\n".join(injection_parts)
        else:
            injection_string = "<past_successes>=== NO RELEVANT EXPERIENCES FOUND ===</past_successes>"
        
        return {
            "retrieved_experiences": results,
            "injection_string": injection_string,
            "count": len(results),
            "query": query_text
        }


# Global singleton instance
experience_buffer = ExperienceBuffer()
