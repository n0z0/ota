package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	MongoURI       = "mongodb://localhost:27017"
	DatabaseName   = "osint_tor"
	CollectionName = "onion_sites"
	NumWorkers     = 1 // Ubah jadi 1 agar aman dari limit token per menit (TPM)
	GroqAPIURL     = "https://api.groq.com/openai/v1/chat/completions"
	GroqModel      = "llama-3.1-8b-instant" // Model gratis dari Groq yang sangat cepat
)

type OnionData struct {
	ID        primitive.ObjectID `bson:"_id,omitempty"`
	URL       string             `bson:"url"`
	CleanText string             `bson:"clean_text"`
	Status    string             `bson:"status"`
}

type AIResult struct {
	Kategori         string   `bson:"kategori" json:"kategori"`
	IsLeakedData     bool     `bson:"is_leaked_data" json:"is_leaked_data"`
	TargetBocor      []string `bson:"target_bocor" json:"target_bocor"`           
	JenisDataBocor   []string `bson:"jenis_data_bocor" json:"jenis_data_bocor"`   
	IdentitasPelaku  []string `bson:"identitas_pelaku" json:"identitas_pelaku"`   
	RingkasanAncaman string   `bson:"ringkasan_ancaman" json:"ringkasan_ancaman"`
}

var db *mongo.Collection
var ctx = context.Background()

func main() {
	// Menggunakan Environment Variable untuk Groq API Key
	apiKey := os.Getenv("GROQ_API_KEY")
	if apiKey == "" {
		log.Fatal("GROQ_API_KEY tidak ditemukan di environment. Set dengan: export GROQ_API_KEY='apikey_anda'")
	}

	clientOptions := options.Client().ApplyURI(MongoURI)
	client, err := mongo.Connect(ctx, clientOptions)
	if err != nil {
		log.Fatalf("Gagal connect MongoDB: %v", err)
	}
	defer client.Disconnect(ctx)

	db = client.Database(DatabaseName).Collection(CollectionName)
	fmt.Println("The Analyst (Groq Version) terhubung!")

	var wg sync.WaitGroup
	jobs := make(chan OnionData, 50)

	for w := 1; w <= NumWorkers; w++ {
		wg.Add(1)
		go aiWorker(w, apiKey, jobs, &wg)
	}

	for {
		var doc OnionData
		err := db.FindOneAndUpdate(
			ctx,
			bson.M{"status": "processing_ai"},
			bson.M{"$set": bson.M{"status": "analyzing"}},
		).Decode(&doc)

		if err != nil {
			if err == mongo.ErrNoDocuments {
				time.Sleep(10 * time.Second)
				continue
			}
			time.Sleep(5 * time.Second)
			continue
		}

		if len(strings.TrimSpace(doc.CleanText)) < 50 {
			markCompleted(doc.ID, AIResult{Kategori: "Halaman Kosong/Error", RingkasanAncaman: "Konten terlalu sedikit."})
			continue
		}

		jobs <- doc
	}
}

func aiWorker(id int, apiKey string, jobs <-chan OnionData, wg *sync.WaitGroup) {
	defer wg.Done()

	for doc := range jobs {
		fmt.Printf("Worker %d menganalisis URL: %s\n", id, doc.URL)

		textToAnalyze := doc.CleanText
		
		// Limit TPM (Token Per Minute) dari Groq gratis cukup ketat (6000 TPM).
		// Kita potong teks di kisaran 6.000 karakter (~1.500 token) agar tidak cepat melebihi batas.
		if len(textToAnalyze) > 6000 {
			textToAnalyze = textToAnalyze[:6000] + "... [Teks dipotong demi limit token]"
		}

		aiResult, err := callGroqAPI(apiKey, textToAnalyze)
		if err != nil {
			log.Printf("Worker %d: Error API untuk %s: %v\n", id, doc.URL, err)

			// Jika error 401 (Invalid API Key) atau 400 (Bad Request / Model Decommissioned), hentikan seluruh program
			if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "400") {
				log.Fatalf("FATAL ERROR: API Error (401/400). Pesan: %v. Program dihentikan.", err)
			}

			db.UpdateOne(ctx, bson.M{"_id": doc.ID}, bson.M{"$set": bson.M{"status": "processing_ai"}})
			
			if strings.Contains(err.Error(), "429") {
				// Kena limit TPM Groq, istirahat lebih lama
				fmt.Printf("Worker %d: Rate limit Groq, istirahat 30 detik...\n", id)
				time.Sleep(30 * time.Second)
			}
			continue
		}

		markCompleted(doc.ID, aiResult)
		
		if aiResult.IsLeakedData {
			fmt.Printf("⚠️ ALERT [Worker %d] DITEMUKAN KEBOCORAN DATA di %s!\n", id, doc.URL)
			fmt.Printf("   -> Target: %v\n", aiResult.TargetBocor)
			fmt.Printf("   -> Jenis Data: %v\n", aiResult.JenisDataBocor)
		} else {
			fmt.Printf("Worker %d: Selesai %s. Kategori: %s\n", id, doc.URL, aiResult.Kategori)
		}
		
		// Delay tiap request agar tidak menghabiskan limit TPM terlalu cepat
		time.Sleep(10 * time.Second)
	}
}

func markCompleted(docID primitive.ObjectID, result AIResult) {
	_, _ = db.UpdateOne(
		ctx,
		bson.M{"_id": docID},
		bson.M{
			"$set": bson.M{
				"status":      "completed",
				"ai_analysis": result,
			},
		},
	)
}

func callGroqAPI(apiKey string, textContent string) (AIResult, error) {
	// Prompt untuk model (Sama dengan versi Gemini, karena instruksi JSON sangat kompatibel)
	systemPrompt := `Anda adalah sistem Cyber Threat Intelligence (CTI) spesialis mendeteksi kebocoran data (Data Breach/Leaked Data) di jaringan Dark Web.
Tugas utama Anda adalah mengidentifikasi apakah teks yang diberikan mengandung diskusi, penawaran jual-beli, atau sampel dari kebocoran data.

Anda HARUS merespons HANYA dalam format JSON yang valid.
Skema JSON:
{
  "kategori": "string (Pilih: Data Leakage, Hacking Forum, Marketplace, Malware/Exploit, Blog, Error Page)",
  "is_leaked_data": boolean (wajib true jika ada penawaran, diskusi, atau sampel kebocoran data),
  "target_bocor": ["array of strings (Nama perusahaan, institusi pemerintah, aplikasi, atau negara asal data yang bocor. Kosongkan jika tidak ada)"],
  "jenis_data_bocor": ["array of strings (Contoh: KTP, NIK, Credit Card, Email, Passwords, Source Code, Database. Kosongkan jika tidak ada)"],
  "identitas_pelaku": ["array of strings (Username penjual/peretas, alamat wallet crypto, email kontak, Jabber/Telegram ID. Kosongkan jika tidak ada)"],
  "ringkasan_ancaman": "string (Analisis singkat 1-2 kalimat mengenai potensi bahaya dari temuan ini. Berbahasa Indonesia.)"
}`

	// Payload JSON sesuai spesifikasi API OpenAI / Groq
	payloadData := map[string]interface{}{
		"model": GroqModel,
		"messages": []map[string]interface{}{
			{
				"role":    "system",
				"content": systemPrompt,
			},
			{
				"role":    "user",
				"content": "Analisis indikasi kebocoran data pada teks berikut:\n\n" + textContent,
			},
		},
		"temperature": 0.1, // Suhu rendah membuat respons Llama 3 sangat konsisten dan struktural
		"response_format": map[string]interface{}{
			"type": "json_object", // Fitur penting Groq untuk memaksa output menjadi JSON
		},
	}

	payloadBytes, err := json.Marshal(payloadData)
	if err != nil {
		return AIResult{}, err
	}

	req, err := http.NewRequest("POST", GroqAPIURL, bytes.NewBuffer(payloadBytes))
	if err != nil {
		return AIResult{}, err
	}
	
	// Autentikasi Groq menggunakan HTTP Header "Bearer"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return AIResult{}, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return AIResult{}, err
	}

	if resp.StatusCode != http.StatusOK {
		return AIResult{}, fmt.Errorf("API Error %d: %s", resp.StatusCode, string(bodyBytes))
	}

	// Parsing struktur Response standar OpenAI
	var groqResp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}

	if err := json.Unmarshal(bodyBytes, &groqResp); err != nil {
		return AIResult{}, fmt.Errorf("gagal parse respons: %v. Raw: %s", err, string(bodyBytes))
	}

	if len(groqResp.Choices) == 0 {
		return AIResult{}, fmt.Errorf("respons API kosong")
	}

	jsonString := groqResp.Choices[0].Message.Content
	
	var result AIResult
	if err := json.Unmarshal([]byte(jsonString), &result); err != nil {
		return AIResult{}, fmt.Errorf("invalid JSON response: %v. Output AI: %s", err, jsonString)
	}

	return result, nil
}