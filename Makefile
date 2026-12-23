CXX = g++
CXXFLAGS = -std=c++20 -O3 -Wall -pthread
LDFLAGS = -loqs -lcrypto -lblake3 -lpthread
TARGET = QuantumNode

all: $(TARGET)

$(TARGET): main.cpp httplib.h
	$(CXX) $(CXXFLAGS) main.cpp -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET)



