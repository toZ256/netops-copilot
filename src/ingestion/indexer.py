import os
import uuid
from pathlib import Path
from pypdf import PdfReader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from qdrant_client import QdrantClient, models
from fastembed import TextEmbedding, SparseTextEmbedding

QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
COLLECTION_NAME = "network_sop_kb"

# Model ringan dengan performa tinggi untuk istilah teknis bahasa Inggris
DENSE_MODEL = "BAAI/bge-small-en-v1.5"
SPARSE_MODEL = "Qdrant/bm25"


def load_documents(kb_dir: str) -> list[dict]:
    """Membaca semua file .md dan .pdf dari folder knowledge_base."""
    docs = []
    for path in Path(kb_dir).rglob("*"):
        if path.suffix.lower() == ".md":
            docs.append({"source": path.name, "text": path.read_text(encoding="utf-8")})
        elif path.suffix.lower() == ".pdf":
            reader = PdfReader(str(path))
            full_text = "\n".join(page.extract_text() or "" for page in reader.pages)
            docs.append({"source": path.name, "text": full_text})
    return docs


def setup_collection(client: QdrantClient, vector_size: int) -> None:
    """Membuat koleksi Qdrant dengan konfigurasi Hybrid (Dense + Sparse)."""
    if client.collection_exists(COLLECTION_NAME):
        client.delete_collection(COLLECTION_NAME)

    client.create_collection(
        collection_name=COLLECTION_NAME,
        vectors_config={
            "dense": models.VectorParams(
                size=vector_size,
                distance=models.Distance.COSINE,
            )
        },
        sparse_vectors_config={
            "sparse": models.SparseVectorParams(
                modifier=models.Modifier.IDF
            )
        },
    )


def ingest_knowledge_base(kb_dir: str = "data/knowledge_base") -> None:
    client = QdrantClient(url=QDRANT_URL)
    dense_encoder = TextEmbedding(model_name=DENSE_MODEL)
    sparse_encoder = SparseTextEmbedding(model_name=SPARSE_MODEL)

    # Cek dimensi vektor secara dinamis
    sample_dim = len(next(dense_encoder.embed(["dimension check"])))
    setup_collection(client, sample_dim)

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=800,
        chunk_overlap=150,
        separators=["\n## ", "\n### ", "\n\n", "\n", " "],
    )

    raw_docs = load_documents(kb_dir)
    points = []

    for doc in raw_docs:
        chunks = splitter.split_text(doc["text"])
        if not chunks:
            continue

        dense_embeddings = list(dense_encoder.embed(chunks))
        sparse_embeddings = list(sparse_encoder.embed(chunks))

        for idx, chunk in enumerate(chunks):
            sparse_vec = sparse_embeddings[idx]
            points.append(
                models.PointStruct(
                    id=str(uuid.uuid4()),
                    vector={
                        "dense": dense_embeddings[idx].tolist(),
                        "sparse": models.SparseVector(
                            indices=sparse_vec.indices.tolist(),
                            values=sparse_vec.values.tolist(),
                        ),
                    },
                    payload={
                        "source": doc["source"],
                        "chunk_index": idx,
                        "content": chunk,
                    },
                )
            )

    if points:
        client.upsert(collection_name=COLLECTION_NAME, points=points)
        print(f"[OK] Berhasil mengindeks {len(points)} chunks dari {len(raw_docs)} dokumen.")


if __name__ == "__main__":
    ingest_knowledge_base()