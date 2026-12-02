package rtls

import (
	"encoding/json"
	"io"
	"io/ioutil"
	"log"
	"os"
	"time"

	"github.com/rs/zerolog"
)

type certConfig struct {
	UUID string
}

type config struct {
	Listen       string
	Listens      []string
	WebListen    string // HTTP management API listen address, e.g. "127.0.0.1:8080"; empty = disabled
	CertGateway  string
	CertsPath    string
	Debug        bool
	LogBufferLen int
	IdleTimeout  int // seconds; 0 = disabled
	Fallback     string
	Rules        []map[string]string
	Certs        map[string]certConfig
	CAPath       string
	logBuffer    *logBuffer
	logger       zerolog.Logger
}

func (s *config) load(path string) *config {
	s.Listen = "[::]:443"
	s.Listens = make([]string, 0)
	s.CertGateway = "https://cert.catofes.com/"
	s.LogBufferLen = 10000

	d, e := ioutil.ReadFile(path)
	if e != nil {
		log.Fatal(e)
	}
	e = json.Unmarshal(d, s)
	if e != nil {
		log.Fatal(e)
	}

	s.logBuffer = (&logBuffer{}).init(s.LogBufferLen)

	var output io.Writer = os.Stdout
	level := zerolog.InfoLevel
	if s.Debug {
		output = zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339}
		level = zerolog.DebugLevel
	}
	s.logger = zerolog.New(io.MultiWriter(output, s.logBuffer)).Level(level).With().Timestamp().Logger()
	return s
}
