import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";

interface Guide {
  title: string;
  description: string;
}
interface Step {
  id: string;
  title: string;
  instruction: string;
  image_path: string | null;
}

export default function PublicGuide() {
  const { slug } = useParams<{ slug: string }>();
  const [data, setData] = useState<{ guide: Guide; steps: Step[] } | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    fetch(`${api.base}/public/guides/${slug}`)
      .then((r) => {
        if (!r.ok) throw new Error("Guide not found");
        return r.json();
      })
      .then(setData)
      .catch((e) => setError(e.message));
  }, [slug]);

  if (error) return <p style={{ padding: 40 }}>{error}</p>;
  if (!data) return <p style={{ padding: 40 }}>Loading...</p>;

  return (
    <div className="reader">
      <h1>{data.guide.title}</h1>
      {data.guide.description && <p className="lead">{data.guide.description}</p>}
      <p className="count">
        {data.steps.length} {data.steps.length === 1 ? "step" : "steps"}
      </p>
      {data.steps.map((s, i) => (
        <section className="step" key={s.id}>
          <div className="head">
            <span className="num" aria-label={`Step ${i + 1}`}>
              {i + 1}
            </span>
            <div className="words">
              <h2>{s.title}</h2>
              <p>{s.instruction}</p>
            </div>
          </div>
          {s.image_path && (
            <div className="shot">
              <img src={`${api.base}/uploads/${s.image_path}`} alt="" />
            </div>
          )}
        </section>
      ))}
    </div>
  );
}
