#include <arpa/inet.h>
#include <bits/stdc++.h>
#include <mutex>
#include <netinet/in.h>
#include <openssl/sha.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#define MAX_LEN 2048
#define PORT 4040

using namespace std;

struct Client {
  int id;
  string name;
  string room;
  int socket;
  thread th;
  bool isWebSocket;
};

vector<Client> clients;
map<string, set<int>> rooms;
mutex clients_mtx, rooms_mtx, cout_mtx;
int client_id_counter = 0;

// Base64 encoding for WebSocket handshake
string base64_encode(const unsigned char *buffer, size_t length) {
  static const char *base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                    "abcdefghijklmnopqrstuvwxyz"
                                    "0123456789+/";

  string ret;
  int i = 0, j = 0;
  unsigned char char_array_3[3], char_array_4[4];

  while (length--) {
    char_array_3[i++] = *(buffer++);
    if (i == 3) {
      char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
      char_array_4[1] =
          ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
      char_array_4[2] =
          ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
      char_array_4[3] = char_array_3[2] & 0x3f;

      for (i = 0; i < 4; i++)
        ret += base64_chars[char_array_4[i]];
      i = 0;
    }
  }

  if (i) {
    for (j = i; j < 3; j++)
      char_array_3[j] = '\0';

    char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
    char_array_4[1] =
        ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
    char_array_4[2] =
        ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);

    for (j = 0; j < i + 1; j++)
      ret += base64_chars[char_array_4[j]];

    while (i++ < 3)
      ret += '=';
  }

  return ret;
}

// WebSocket handshake
bool websocket_handshake(int socket_fd) {
  char buffer[MAX_LEN];
  int bytes = recv(socket_fd, buffer, MAX_LEN, 0);
  if (bytes <= 0)
    return false;

  buffer[bytes] = '\0';
  string request(buffer);

  // Check if it's a WebSocket upgrade request
  if (request.find("Upgrade: websocket") == string::npos) {
    return false; // Not a WebSocket connection
  }

  // Extract Sec-WebSocket-Key
  size_t key_pos = request.find("Sec-WebSocket-Key: ");
  if (key_pos == string::npos)
    return false;

  key_pos += 19;
  size_t key_end = request.find("\r\n", key_pos);
  string key = request.substr(key_pos, key_end - key_pos);

  // Generate accept key
  string magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  string accept_key_str = key + magic;

  unsigned char hash[SHA_DIGEST_LENGTH];
  SHA1((unsigned char *)accept_key_str.c_str(), accept_key_str.length(), hash);
  string accept_key = base64_encode(hash, SHA_DIGEST_LENGTH);

  // Send handshake response
  string response = "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: " +
                    accept_key + "\r\n\r\n";

  send(socket_fd, response.c_str(), response.length(), 0);
  return true;
}

// Decode WebSocket frame
string decode_websocket_frame(char *buffer, int length) {
  if (length < 2)
    return "";

  unsigned char *data = (unsigned char *)buffer;
  int payload_length = data[1] & 0x7F;
  int mask_offset = 2;

  if (payload_length == 126) {
    payload_length = (data[2] << 8) | data[3];
    mask_offset = 4;
  } else if (payload_length == 127) {
    mask_offset = 10;
  }

  bool is_masked = (data[1] & 0x80) != 0;
  if (!is_masked)
    return "";

  unsigned char mask[4];
  for (int i = 0; i < 4; i++) {
    mask[i] = data[mask_offset + i];
  }

  string decoded;
  int data_offset = mask_offset + 4;
  for (int i = 0; i < payload_length && (data_offset + i) < length; i++) {
    decoded += (char)(data[data_offset + i] ^ mask[i % 4]);
  }

  return decoded;
}

// Encode WebSocket frame
vector<unsigned char> encode_websocket_frame(const string &message) {
  vector<unsigned char> frame;

  frame.push_back(0x81); // Text frame

  size_t len = message.length();
  if (len <= 125) {
    frame.push_back(len);
  } else if (len <= 65535) {
    frame.push_back(126);
    frame.push_back((len >> 8) & 0xFF);
    frame.push_back(len & 0xFF);
  } else {
    frame.push_back(127);
    for (int i = 7; i >= 0; i--) {
      frame.push_back((len >> (i * 8)) & 0xFF);
    }
  }

  for (char c : message) {
    frame.push_back(c);
  }

  return frame;
}

void log_message(const string &msg) {
  lock_guard<mutex> guard(cout_mtx);
  cout << "[SERVER] " << msg << endl;
}

void send_to_client(int socket_fd, const string &message, bool isWebSocket) {
  if (isWebSocket) {
    vector<unsigned char> frame = encode_websocket_frame(message);
    send(socket_fd, frame.data(), frame.size(), 0);
  } else {
    string msg = message + "\n";
    send(socket_fd, msg.c_str(), msg.length(), 0);
  }
}

void broadcast_to_room(const string &room_name, const string &message,
                       int exclude_id = -1) {
  lock_guard<mutex> guard1(rooms_mtx);
  lock_guard<mutex> guard2(clients_mtx);

  if (rooms.find(room_name) == rooms.end())
    return;

  for (int client_id : rooms[room_name]) {
    if (client_id == exclude_id)
      continue;

    for (auto &client : clients) {
      if (client.id == client_id) {
        send_to_client(client.socket, message, client.isWebSocket);
        break;
      }
    }
  }
}

void join_room(int client_id, const string &room_name) {
  lock_guard<mutex> guard(rooms_mtx);

  for (auto &[room, members] : rooms) {
    members.erase(client_id);
  }

  rooms[room_name].insert(client_id);

  for (auto &client : clients) {
    if (client.id == client_id) {
      client.room = room_name;
      break;
    }
  }
}

void list_rooms(int socket_fd, bool isWebSocket) {
  lock_guard<mutex> guard(rooms_mtx);

  string response = "ROOMS:";
  for (const auto &[room_name, members] : rooms) {
    if (!members.empty()) {
      response += room_name + "(" + to_string(members.size()) + "),";
    }
  }
  send_to_client(socket_fd, response, isWebSocket);
}

void list_users_in_room(int socket_fd, const string &room_name,
                        bool isWebSocket) {
  lock_guard<mutex> guard1(rooms_mtx);
  lock_guard<mutex> guard2(clients_mtx);

  string response = "USERS:";
  if (rooms.find(room_name) != rooms.end()) {
    for (int client_id : rooms[room_name]) {
      for (const auto &client : clients) {
        if (client.id == client_id) {
          response += client.name + ",";
          break;
        }
      }
    }
  }
  send_to_client(socket_fd, response, isWebSocket);
}

void remove_client(int client_id) {
  lock_guard<mutex> guard1(clients_mtx);
  lock_guard<mutex> guard2(rooms_mtx);

  for (auto &[room, members] : rooms) {
    members.erase(client_id);
  }

  for (auto it = clients.begin(); it != clients.end(); ++it) {
    if (it->id == client_id) {
      if (it->th.joinable()) {
        it->th.detach();
      }
      close(it->socket);
      clients.erase(it);
      break;
    }
  }
}

void handle_client(int client_socket, int client_id) {
  // Try WebSocket handshake
  bool isWebSocket = websocket_handshake(client_socket);

  char buffer[MAX_LEN];
  string client_name;
  string current_room;

  // Update client WebSocket status
  {
    lock_guard<mutex> guard(clients_mtx);
    for (auto &client : clients) {
      if (client.id == client_id) {
        client.isWebSocket = isWebSocket;
        break;
      }
    }
  }

  // Receive client name
  int bytes = recv(client_socket, buffer, MAX_LEN, 0);
  if (bytes <= 0) {
    remove_client(client_id);
    return;
  }

  if (isWebSocket) {
    client_name = decode_websocket_frame(buffer, bytes);
  } else {
    buffer[bytes] = '\0';
    client_name = string(buffer);
  }

  // Update client name
  {
    lock_guard<mutex> guard(clients_mtx);
    for (auto &client : clients) {
      if (client.id == client_id) {
        client.name = client_name;
        break;
      }
    }
  }

  log_message("Client connected: " + client_name +
              " (ID: " + to_string(client_id) +
              ", WebSocket: " + (isWebSocket ? "yes" : "no") + ")");
  send_to_client(client_socket, "WELCOME:" + client_name, isWebSocket);

  while (true) {
    bytes = recv(client_socket, buffer, MAX_LEN, 0);
    if (bytes <= 0)
      break;

    string message;
    if (isWebSocket) {
      message = decode_websocket_frame(buffer, bytes);
      if (message.empty())
        continue;
    } else {
      buffer[bytes] = '\0';
      message = string(buffer);
    }

    if (message.rfind("JOIN:", 0) == 0) {
      string room_name = message.substr(5);

      if (!current_room.empty()) {
        broadcast_to_room(current_room,
                          "SYSTEM:" + client_name + " left the room",
                          client_id);
        log_message(client_name + " left room: " + current_room);
      }

      join_room(client_id, room_name);
      current_room = room_name;

      send_to_client(client_socket, "JOINED:" + room_name, isWebSocket);
      broadcast_to_room(room_name, "SYSTEM:" + client_name + " joined the room",
                        client_id);

      log_message(client_name + " joined room: " + room_name);
      list_users_in_room(client_socket, room_name, isWebSocket);
    } else if (message == "LIST") {
      list_rooms(client_socket, isWebSocket);
    } else if (message == "USERS") {
      list_users_in_room(client_socket, current_room, isWebSocket);
    } else if (message.rfind("MSG:", 0) == 0) {
      string msg = message.substr(4);
      if (!current_room.empty()) {
        string formatted = "MSG:" + client_name + ":" + msg;
        broadcast_to_room(current_room, formatted, client_id);
        log_message("[" + current_room + "] " + client_name + ": " + msg);
      }
    } else if (message == "EXIT") {
      break;
    }
  }

  if (!current_room.empty()) {
    broadcast_to_room(current_room, "SYSTEM:" + client_name + " left the room",
                      client_id);
  }

  log_message("Client disconnected: " + client_name);
  remove_client(client_id);
}

int main() {
  int server_socket = socket(AF_INET, SOCK_STREAM, 0);
  if (server_socket == -1) {
    perror("Socket creation failed");
    return 1;
  }

  int opt = 1;
  setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  sockaddr_in address;
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = INADDR_ANY;
  address.sin_port = htons(PORT);

  if (bind(server_socket, (struct sockaddr *)&address, sizeof(address)) < 0) {
    perror("Bind failed");
    return 1;
  }

  if (listen(server_socket, 10) < 0) {
    perror("Listen failed");
    return 1;
  }

  cout << "\n========================================" << endl;
  cout << "  Room-Based Chat Server Started" << endl;
  cout << "  Port: " << PORT << endl;
  cout << "  WebSocket: Enabled" << endl;
  cout << "========================================\n" << endl;

  while (true) {
    sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    int client_socket =
        accept(server_socket, (struct sockaddr *)&client_addr, &client_len);

    if (client_socket == -1) {
      perror("Accept failed");
      continue;
    }

    client_id_counter++;
    thread t(handle_client, client_socket, client_id_counter);

    {
      lock_guard<mutex> guard(clients_mtx);
      clients.push_back(
          {client_id_counter, "", "", client_socket, move(t), false});
    }
  }

  close(server_socket);
  return 0;
}
