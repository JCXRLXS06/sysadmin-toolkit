-- Inventario de equipos e incidencias (MySQL 8)
CREATE DATABASE IF NOT EXISTS inventario;
USE inventario;

CREATE TABLE equipos (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre VARCHAR(50) NOT NULL UNIQUE,
  ip VARCHAR(45) NOT NULL,
  tipo ENUM('servidor','pc','red') NOT NULL
);

CREATE TABLE incidencias (
  id INT AUTO_INCREMENT PRIMARY KEY,
  equipo_id INT NOT NULL,
  descripcion VARCHAR(200) NOT NULL,
  abierta DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  cerrada DATETIME NULL,
  FOREIGN KEY (equipo_id) REFERENCES equipos(id)
);

INSERT INTO equipos (nombre, ip, tipo) VALUES
  ('srv-ad','192.168.1.10','servidor'), ('sw-aula','192.168.1.2','red');
INSERT INTO incidencias (equipo_id, descripcion) VALUES (1,'Disco al 90 %');

CREATE VIEW pendientes AS
  SELECT e.nombre, i.descripcion, i.abierta
  FROM incidencias i JOIN equipos e ON e.id = i.equipo_id
  WHERE i.cerrada IS NULL;
