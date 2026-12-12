import os
from qdrant_client import QdrantClient, models
from fastembed import TextEmbedding, SparseTextEmbedding
from fastembed.rerank.cross_encoder import TextCrossEncoder

QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
COLLECTION_NAME = "network_sop_kb"

_client = QdrantClient(url=QDRANT_URL)
_dense_encoder = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
_sparse_encoder = SparseTextEmbedding(model_name="Qdrant/bm25")
_reranker = TextCrossEncoder(model_name="BAAI/bge-reranker-base")


def search_network_sop(query: str, top_k: int = 4) -> list[dict]:
    """
    Mencari prosedur troubleshooting jaringan resmi (Cisco IOS, OSPF, VLAN, TCP/IP)
    dari Knowledge Base menggunakan Hybrid Search (Dense + BM25) dan Cross-Encoder Reranking.
    """
    dense_vec = next(_dense_encoder.embed([query])).tolist()
    sparse_raw = next(_sparse_encoder.embed([query]))
    sparse_vec = models.SparseVector(
        indices=sparse_raw.indices.tolist(),
        values=sparse_raw.values.tolist(),
    )

    # Tahap 1: Prefetch Top-15 kandidat menggunakan RRF Fusion
    search_result = _client.query_points(
        collection_name=COLLECTION_NAME,
        prefetch=[
            models.Prefetch(query=dense_vec, using="dense", limit=15),
            models.Prefetch(query=sparse_vec, using="sparse", limit=15),
        ],
        query=models.FusionQuery(fusion=models.Fusion.RRF),
        limit=15,
    )

    candidates = [hit.payload for hit in search_result.points if hit.payload]
    if not candidates:
        return []

    # Tahap 2: Reranking dengan Cross-Encoder untuk akurasi tinggi
    passages = [c["content"] for c in candidates]
    scores = list(_reranker.rerank(query, passages))

    ranked = sorted(
        zip(candidates, scores),
        key=lambda x: x[1],
        reverse=True,
    )[:top_k]

    return [
        {
            "source": item["source"],
            "relevance_score": round(float(score), 4),
            "content": item["content"],
        }
        for item, score in ranked
        if float(score) > 1.0
    ]